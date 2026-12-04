#include "dcr_NetLink.h"

#include <dcr_Files.h>
#include <dcr_IFileStorage.h>
#include <dcr_FatalHandler.h>
#include <dcr_TaskManager.h>
#include <dcr_taskManager/FreeRtosRaii.h>
#include <dcr_taskManager/MutexRegistry.h>
#include <dcr_Logger.h>
#include "esp_netif.h"
#include "esp_wifi.h"
#include "esp_task.h"
#include "ping/ping_sock.h"
#include <ArduinoJson.h>
#include <algorithm>
#include <atomic>

#undef LOG_TAG
#define LOG_TAG "WIFI"

extern bool wifiConnectedAtSomePoint;

namespace
{
  FreeRtosRaii::Mutex &wifiLoopMutex()
  {
    static FreeRtosRaii::Mutex m;
    return m;
  }

  FreeRtosRaii::Mutex &cachedDetailsMutex()
  {
    static FreeRtosRaii::Mutex m;
    return m;
  }
}

// =============================================================================
// File-scope helpers
// =============================================================================
namespace
{
  constexpr uint8_t WIFI_BSSID_ATTEMPTS_PER_AP = 2;
  // After aborting a previous attempt with WiFi.disconnect(), wait this long
  // before capturing the disconnect-event baseline so the aborted attempt's
  // async STA_DISCONNECTED event is not attributed to the new attempt.
  constexpr uint32_t WIFI_DISCONNECT_FLUSH_MS = 100;
  // Pause between a failed attempt and the next one. Retrying the instant an
  // AUTH_FAIL arrives trips auth rate-limiting on some APs, and band-steering
  // controllers deliberately reject the first rapid 2.4 GHz auth attempts.
  constexpr uint32_t WIFI_ATTEMPT_BACKOFF_MS = 1500;
  constexpr uint32_t WIFI_SCAN_TASK_STACK_SIZE = 3584;
  constexpr UBaseType_t WIFI_SCAN_TASK_PRIORITY = 1;
  constexpr BaseType_t WIFI_SCAN_TASK_CORE = tskNO_AFFINITY;
  constexpr uint32_t WIFI_SCAN_RETRY_MS = 3000;
  constexpr uint32_t WIFI_CONNECT_RETRY_MS = 1000;

  // DNS handling runs once per association. GOT_IP can fire again on DHCP
  // renew without an intervening STA_DISCONNECTED, so this flag is cleared on
  // every connect, disconnect, and lost-IP event.
  bool s_dnsOverrideApplied = false;

  // Monotonic counter of STA_DISCONNECTED events. Used to detect "association
  // dropped during a connect attempt" without polling status. Atomic so the
  // HTTP connection pool (HTTP::ConnectionPool) can read it from other tasks
  // to detect a stale cached socket fd after a WiFi blip.
  std::atomic<uint32_t> s_disconnectEventSeq{0};

  // Reason code of the most recent STA_DISCONNECTED event, for attempt-failure
  // logging. Written by the WiFi event task, read by the scheduler.
  std::atomic<uint8_t> s_lastDisconnectReason{0};

  // True between GOT_IP and the next STA_DISCONNECTED / LOST_IP. WiFi.status()
  // is not cleared on an AUTH_EXPIRE deauth (arduino-esp32 2.0.17 leaves that
  // branch empty), so it is not a usable liveness signal on its own.
  std::atomic<bool> s_staHasIp{false};

  // Gateway reachability probe. Association plus a DHCP lease does not prove
  // the path works: a wedged AP keeps the link up while dropping all traffic.
  constexpr uint32_t WIFI_LINK_PROBE_INTERVAL_MS = 120000;
  constexpr uint32_t WIFI_LINK_PROBE_SETTLE_MS = 15000;
  constexpr uint32_t WIFI_LINK_PROBE_DEADLINE_MS = 10000;
  constexpr uint8_t WIFI_LINK_PROBE_FAILURES = 3;

  // esp_ping_delete_session() lets its task exit asynchronously, so a torn-down
  // session's callbacks can still land. They carry their generation in cb_args
  // and are ignored once it no longer matches.
  std::atomic<uint32_t> s_probeGeneration{0};
  std::atomic<uint32_t> s_probeReplies{0};
  std::atomic<bool> s_probeDone{false};

  void onProbeSuccess(esp_ping_handle_t, void *args)
  {
    if (reinterpret_cast<uintptr_t>(args) == s_probeGeneration.load(std::memory_order_relaxed))
      s_probeReplies.fetch_add(1, std::memory_order_relaxed);
  }

  void onProbeEnd(esp_ping_handle_t, void *args)
  {
    if (reinterpret_cast<uintptr_t>(args) == s_probeGeneration.load(std::memory_order_relaxed))
      s_probeDone.store(true, std::memory_order_release);
  }

  String formatBssid(const uint8_t *bssid)
  {
    if (!bssid)
      return "";
    char buf[18];
    snprintf(buf, sizeof(buf), "%02X:%02X:%02X:%02X:%02X:%02X",
             bssid[0], bssid[1], bssid[2], bssid[3], bssid[4], bssid[5]);
    return String(buf);
  }

  bool hasUsableDns(const IPAddress &dns)
  {
    return dns != IPAddress(0, 0, 0, 0);
  }

  // Third resolver slot, behind both DHCP servers: lwip only asks it once the
  // provider resolvers have timed out, so a filtering or dead site DNS does
  // not take the API host down with it.
  bool ensureFallbackDns()
  {
    esp_netif_t *staNetif = esp_netif_get_handle_from_ifkey("WIFI_STA_DEF");
    if (!staNetif)
      return false;

    esp_netif_dns_info_t dns = {};
    dns.ip.type = ESP_IPADDR_TYPE_V4;
    dns.ip.u_addr.ip4.addr = static_cast<uint32_t>(IPAddress(1, 1, 1, 1));
    return esp_netif_set_dns_info(staNetif, ESP_NETIF_DNS_FALLBACK, &dns) == ESP_OK;
  }

  bool applyFallbackDns()
  {
    esp_netif_t *staNetif = esp_netif_get_handle_from_ifkey("WIFI_STA_DEF");
    if (!staNetif)
    {
      debugW("Public DNS fallback failed; WIFI_STA_DEF netif unavailable");
      return false;
    }

    esp_netif_dns_info_t dns = {};
    dns.ip.type = ESP_IPADDR_TYPE_V4;

    dns.ip.u_addr.ip4.addr = static_cast<uint32_t>(IPAddress(1, 0, 0, 1));
    const esp_err_t mainErr = esp_netif_set_dns_info(staNetif, ESP_NETIF_DNS_MAIN, &dns);
    if (mainErr != ESP_OK)
    {
      debugW("Public DNS fallback failed; main DNS set error: %s", esp_err_to_name(mainErr));
      return false;
    }

    dns.ip.u_addr.ip4.addr = static_cast<uint32_t>(IPAddress(8, 8, 4, 4));
    const esp_err_t backupErr = esp_netif_set_dns_info(staNetif, ESP_NETIF_DNS_BACKUP, &dns);
    if (backupErr != ESP_OK)
    {
      debugW("Public DNS fallback failed; backup DNS set error: %s", esp_err_to_name(backupErr));
      return false;
    }

    return true;
  }

  const char *wifiDisconnectReasonToString(uint8_t reason)
  {
    switch (reason)
    {
    case WIFI_REASON_UNSPECIFIED:
      return "UNSPECIFIED";
    case WIFI_REASON_AUTH_EXPIRE:
      return "AUTH_EXPIRE";
    case WIFI_REASON_AUTH_LEAVE:
      return "AUTH_LEAVE";
    case 4: // ASSOC_EXPIRE, IDF 6: DISASSOC_DUE_TO_INACTIVITY
      return "ASSOC_EXPIRE";
    case WIFI_REASON_ASSOC_TOOMANY:
      return "ASSOC_TOOMANY";
    case 6: // NOT_AUTHED, IDF 6: CLASS2_FRAME_FROM_NONAUTH_STA
      return "NOT_AUTHED";
    case 7: // NOT_ASSOCED, IDF 6: CLASS3_FRAME_FROM_NONASSOC_STA
      return "NOT_ASSOCED";
    case WIFI_REASON_ASSOC_LEAVE:
      return "ASSOC_LEAVE";
    case WIFI_REASON_ASSOC_NOT_AUTHED:
      return "ASSOC_NOT_AUTHED";
    case WIFI_REASON_DISASSOC_PWRCAP_BAD:
      return "DISASSOC_PWRCAP_BAD";
    case WIFI_REASON_DISASSOC_SUPCHAN_BAD:
      return "DISASSOC_SUPCHAN_BAD";
    case WIFI_REASON_BSS_TRANSITION_DISASSOC:
      return "BSS_TRANSITION_DISASSOC";
    case WIFI_REASON_IE_INVALID:
      return "IE_INVALID";
    case WIFI_REASON_MIC_FAILURE:
      return "MIC_FAILURE";
    case WIFI_REASON_4WAY_HANDSHAKE_TIMEOUT:
      return "4WAY_HANDSHAKE_TIMEOUT";
    case WIFI_REASON_GROUP_KEY_UPDATE_TIMEOUT:
      return "GROUP_KEY_UPDATE_TIMEOUT";
    case WIFI_REASON_IE_IN_4WAY_DIFFERS:
      return "IE_IN_4WAY_DIFFERS";
    case WIFI_REASON_GROUP_CIPHER_INVALID:
      return "GROUP_CIPHER_INVALID";
    case WIFI_REASON_PAIRWISE_CIPHER_INVALID:
      return "PAIRWISE_CIPHER_INVALID";
    case WIFI_REASON_AKMP_INVALID:
      return "AKMP_INVALID";
    case WIFI_REASON_UNSUPP_RSN_IE_VERSION:
      return "UNSUPP_RSN_IE_VERSION";
    case WIFI_REASON_INVALID_RSN_IE_CAP:
      return "INVALID_RSN_IE_CAP";
    case WIFI_REASON_802_1X_AUTH_FAILED:
      return "802_1X_AUTH_FAILED";
    case WIFI_REASON_CIPHER_SUITE_REJECTED:
      return "CIPHER_SUITE_REJECTED";
    case WIFI_REASON_BEACON_TIMEOUT:
      return "BEACON_TIMEOUT";
    case WIFI_REASON_NO_AP_FOUND:
      return "NO_AP_FOUND";
    case WIFI_REASON_AUTH_FAIL:
      return "AUTH_FAIL";
    case WIFI_REASON_ASSOC_FAIL:
      return "ASSOC_FAIL";
    case WIFI_REASON_HANDSHAKE_TIMEOUT:
      return "HANDSHAKE_TIMEOUT";
    case WIFI_REASON_CONNECTION_FAIL:
      return "CONNECTION_FAIL";
    case WIFI_REASON_AP_TSF_RESET:
      return "AP_TSF_RESET";
    case WIFI_REASON_ROAMING:
      return "ROAMING";
    default:
      return "UNKNOWN";
    }
  }

  String stateToString(WiFiState s)
  {
    switch (s)
    {
    case WiFiState::WiFiOff:
      return "WiFi Off";
    case WiFiState::WiFiConnecting:
      return "WiFi Connecting";
    case WiFiState::WiFiConnected:
      return "WiFi Connected";
    case WiFiState::WiFiDisconnected:
      return "WiFi Disconnected";
    case WiFiState::WiFiError:
      return "WiFi Error";
    }
    return "Unknown";
  }

  void registerWiFiEventsOnce()
  {
    static bool registered = false;
    if (registered)
      return;

    WiFi.onEvent([](WiFiEvent_t event, WiFiEventInfo_t info)
                 {
            switch (event)
            {
            case ARDUINO_EVENT_WIFI_STA_CONNECTED:
                s_dnsOverrideApplied = false;
                debugI("Connected to %s | channel %d | BSSID %s",
                       reinterpret_cast<const char *>(info.wifi_sta_connected.ssid),
                       info.wifi_sta_connected.channel,
                       formatBssid(info.wifi_sta_connected.bssid).c_str());
                break;

            case ARDUINO_EVENT_WIFI_STA_DISCONNECTED:
                s_dnsOverrideApplied = false;
                s_staHasIp.store(false, std::memory_order_relaxed);
                s_lastDisconnectReason.store(info.wifi_sta_disconnected.reason,
                                             std::memory_order_relaxed);
                s_disconnectEventSeq.fetch_add(1, std::memory_order_relaxed);
                debugW("Disconnected | reason %d (%s) | BSSID %s | last RSSI %d",
                       info.wifi_sta_disconnected.reason,
                       wifiDisconnectReasonToString(info.wifi_sta_disconnected.reason),
                       formatBssid(info.wifi_sta_disconnected.bssid).c_str(),
                       WiFi.RSSI());
                break;

            case ARDUINO_EVENT_WIFI_STA_GOT_IP:
            {
                s_staHasIp.store(true, std::memory_order_relaxed);
                IPAddress dns1 = WiFi.dnsIP(0);
                IPAddress dns2 = WiFi.dnsIP(1);
                debugI("GOT_IP | IP %s | GW %s | DNS(dhcp) %s, %s",
                       WiFi.localIP().toString().c_str(),
                       WiFi.gatewayIP().toString().c_str(),
                       dns1.toString().c_str(),
                       dns2.toString().c_str());

                if (s_dnsOverrideApplied) break;

                if (hasUsableDns(dns1) || hasUsableDns(dns2))
                {
                    if (ensureFallbackDns())
                        debugI("DHCP DNS present; added public fallback DNS (1.1.1.1)");
                    else
                        debugI("DHCP DNS present; keeping provider DNS");
                    s_dnsOverrideApplied = true;
                    break;
                }

                const bool ok = applyFallbackDns();
                if (ok)
                  debugI("DHCP DNS missing; applied public fallback DNS (1.0.0.1, 8.8.4.4)");
                else
                  debugW("Public DNS fallback failed; leaving DNS unchanged");
                s_dnsOverrideApplied = true;
                break;
            }

            case ARDUINO_EVENT_WIFI_STA_LOST_IP:
                s_dnsOverrideApplied = false;
                s_staHasIp.store(false, std::memory_order_relaxed);
                debugW("LOST_IP | DHCP renewal failed");
                break;

            default:
                break;
            } });
    registered = true;
  }

  // Configure STA mode and disable flash persistence. Idempotent.
  void configureStationMode()
  {
    WiFi.persistent(false);

    // NetLink owns reconnection. The Arduino core's auto-reconnect re-issues
    // WiFi.begin() with the last config — including a stale pinned BSSID and
    // channel — and races the scheduler's candidate sweep.
    WiFi.setAutoReconnect(false);

    // The core default (WPA2) rejects WPA/TKIP-only home routers outright.
    WiFi.setMinSecurity(WIFI_AUTH_WPA_PSK);

    WiFi.mode(WIFI_STA);

    const esp_err_t err = esp_wifi_set_storage(WIFI_STORAGE_RAM);
    if (err != ESP_OK)
    {
      debugE("esp_wifi_set_storage(WIFI_STORAGE_RAM) failed: %s", esp_err_to_name(err));
    }

    registerWiFiEventsOnce();
  }
} // namespace

uint32_t NetLink::globalDisconnectEventSeq()
{
  return s_disconnectEventSeq.load(std::memory_order_relaxed);
}

uint32_t NetLink::disconnectEventSeq() const
{
  return s_disconnectEventSeq.load(std::memory_order_relaxed);
}

bool NetLink::isConnected() const
{
  return WiFi.isConnected() && s_staHasIp.load(std::memory_order_relaxed);
}

int NetLink::rssi() const
{
  return WiFi.RSSI();
}

// =============================================================================
// Construction & lifecycle
// =============================================================================

NetLink::NetLink()
{
  wifiLoopMutex().ensureCreated();
}

void NetLink::setCallbacks(const NetLinkCallbacks &callbacks)
{
  std::lock_guard<FreeRtosRaii::Mutex> lock(wifiLoopMutex());
  _cb = callbacks;
}

void NetLink::setFactoryCredentials(const char *ssid, const char *password)
{
  _factorySsid = ssid ? String(ssid) : String();
  _factoryPassword = password ? String(password) : String();
}

bool NetLink::_isFactoryNetworkSsid(const String &ssid) const
{
  return !_factorySsid.isEmpty() && ssid == _factorySsid;
}

void NetLink::init()
{
  debugI("NetLink: Initialising...");
  RtosUtils::registerMutex(wifiLoopMutex(), "wifiLoop");
  _migrateLegacyCredentialsIfNeeded();
  configureStationMode();
  WiFi.setSleep(_cb.isBleActive && _cb.isBleActive());

  if (_cb.isCellularPreferred && _cb.isCellularPreferred())
  {
    _doOff();
    debugI("Cellular is preferred transport. Skipping WiFi auto-connect at boot.");
    return;
  }

  _state = WiFiState::WiFiDisconnected;
  _usingFactoryCreds = false;
  _bootAutoConnectPending = true;
  _bootAutoConnectAt = millis() + WIFI_BOOT_CONNECT_DELAY_MS;
  debugD("Delaying boot auto-connect by %lu ms.",
         static_cast<unsigned long>(WIFI_BOOT_CONNECT_DELAY_MS));
}

void NetLink::loop()
{
  bool playConnectedBuzzer = false;

  auto lock = FreeRtosRaii::tryLock(wifiLoopMutex(), pdMS_TO_TICKS(5000));
  if (!lock)
  {
    debugE("loop: mutex timeout");
    return;
  }

  // 1. Process pending commands. Snapshot-and-clear in one step so a command
  //    issued while this block runs is kept for the next iteration.
  if (!_scanRadioBusy)
  {
    const uint8_t pending = _pending.exchange(PendingNone);

    // A scan handover supersedes the radio commands it was queued alongside:
    // beginScan() hands the radio to the UI, and endScan() re-queues a connect.
    if (pending & PendingScan)
    {
      _doScanHandover();
    }
    else
    {
      bool wantConnect = (pending & PendingConnect) != 0;

      if (pending & PendingTurnOn)
        _doOn();
      if (pending & PendingTurnOff)
      {
        _doOff();
        wantConnect = false;
      }
      if (pending & PendingDisconnect)
        _doDisconnect();

      if (wantConnect)
      {
        if (_scanInProgress)
          _pending |= PendingConnect;
        else
          _doConnect();
      }
    }
  }

  // 2. Boot delay and connection state machine.
  if (!_scanInProgress)
  {
    _serviceBootAutoConnect();
    _serviceConnectionAttempt();
  }

  // 3. Refresh derived state, run timers.
  _refreshConnectionState();
  _checkTimeouts();

  if (!wifiConnectedAtSomePoint && WiFi.isConnected())
  {
    wifiConnectedAtSomePoint = true;
  }

  // 4. Detect changes for logging and connected callbacks.
  WiFiDetails current = _buildStatus();
  const bool changed = (current.state != _cachedDetails.state ||
                        current.ssid != _cachedDetails.ssid ||
                        current.ip != _cachedDetails.ip);

  if (changed)
  {
    debugI("WiFi details updated:");
    debugI("         State: %s", stateToString(current.state).c_str());
    if (current.state == WiFiState::WiFiConnected)
    {
      debugI("         SSID: %s", current.ssid.c_str());
      debugI("         IP  : %s", current.ip.toString().c_str());
      debugI("         RSSI: %d", current.rssi);
      debugI("         Time Connected (ms): %d", current.timeConnected);
    }
    else if (!current.offMessage.isEmpty())
    {
      debugI("         %s", current.offMessage.c_str());
    }
  }

  if (current.state == WiFiState::WiFiConnected &&
      _cachedDetails.state != WiFiState::WiFiConnected)
  {
    playConnectedBuzzer = true;
  }

  // 5. Recovery: cycle the radio after prolonged disconnection, and probe the
  //    gateway while connected.
  if (!_scanInProgress)
  {
    _serviceDisconnectRecovery();
    _serviceLinkProbe();
  }
  if (auto detailsLock = FreeRtosRaii::tryLock(cachedDetailsMutex(), pdMS_TO_TICKS(50)))
    _cachedDetails = current;

  if (playConnectedBuzzer)
  {
    if (_cb.onBuzz) _cb.onBuzz();
  }
}

// =============================================================================
// Public commands
// =============================================================================

void NetLink::on()
{
  if (_state != WiFiState::WiFiOff && !(_pending.load() & PendingTurnOff))
    return;

  _sweepFailures = 0;
  _pending &= ~PendingTurnOff;
  _pending |= PendingTurnOn;
  debugI("WiFi turn on requested");
}

void NetLink::off()
{
  if (_state == WiFiState::WiFiOff && !(_pending.load() & PendingTurnOn))
    return;

  _pending &= ~(PendingTurnOn | PendingConnect);
  _pending |= PendingTurnOff;
  debugI("WiFi turn off requested");
}

void NetLink::connect()
{
  _sweepFailures = 0;
  _pending |= PendingConnect;
  debugI("WiFi connection requested");
}

void NetLink::disconnect()
{
  _pending |= PendingDisconnect;
  debugI("WiFi disconnect requested");
}

void NetLink::requestSilentReconnect()
{
  _pending |= (PendingDisconnect | PendingConnect);
  debugI("WiFi silent reconnect requested");
}

void NetLink::resetConfig()
{
  Files::deleteFile(WIFI_NETWORKS_FILE);
  if (auto lock = FreeRtosRaii::tryLock(wifiLoopMutex(), pdMS_TO_TICKS(3000)))
  {
    _resetScheduler();
  }
  debugI("WiFi configuration reset.");
  off();
}

void NetLink::prepareForExternalTransport()
{
  // Take the mutex defensively; if it isn't available the caller is racing
  // against loop(). The timeout path is last-resort only and may still overlap
  // an in-flight ESP-IDF WiFi call.
  if (auto lock = FreeRtosRaii::tryLock(wifiLoopMutex(), pdMS_TO_TICKS(3000)))
  {
    _turnOnAfterMs = 0;
    _disconnectionStartTime = 0;
    _pending = PendingNone;
    _scanRadioHandedOver = false;
    _doOff();
    return;
  }

  debugE("prepareForExternalTransport: mutex timeout; forcing radio off.");
  _pending = PendingNone;
  _scanRadioHandedOver = false;
  vTaskDelay(pdMS_TO_TICKS(50));
  WiFi.disconnect(false, false);
  WiFi.mode(WIFI_OFF);
  _state = WiFiState::WiFiOff;
}

WiFiDetails NetLink::getStatus()
{
  if (auto lock = FreeRtosRaii::tryLock(wifiLoopMutex(), pdMS_TO_TICKS(50)))
  {
    WiFiDetails d = _buildStatus();
    return d;
  }
  if (auto detailsLock = FreeRtosRaii::tryLock(cachedDetailsMutex(), pdMS_TO_TICKS(50)))
    return _cachedDetails;
  return WiFiDetails{};
}

void NetLink::beginScan()
{
  // Callers run on the UI task; the radio cycle is blocking, so only flag the
  // request here and let loop() do the work. Poll isScanReady() before scanning.
  _scanInProgress = true;
  _scanRadioHandedOver = false;
  _pending = PendingScan;
}

void NetLink::endScan()
{
  if (!_scanInProgress.exchange(false))
    return;

  _scanRadioHandedOver = false;
  _pending &= ~PendingScan;
  _pending |= PendingConnect;
}

// =============================================================================
// Internal transitions (mutex must be held)
// =============================================================================

void NetLink::_doOn()
{
  WiFi.enableSTA(true);
  configureStationMode();
  WiFi.setSleep(_cb.isBleActive && _cb.isBleActive());
  _bootAutoConnectPending = false;
  _bootAutoConnectAt = 0;
  _doConnect();
}

void NetLink::_doOff()
{
  // Cancel any queued drop-triggered reconnect; turning the radio off wins.
  _pending &= ~PendingConnect;
  _bootAutoConnectPending = false;
  _bootAutoConnectAt = 0;
  _stopLinkProbe();
  _resetScheduler();
  _connectInProgress = false;
  _retryConnectAt = 0;
  _turnOnAfterMs = 0;
  WiFi.disconnect(false, false);
  WiFi.mode(WIFI_OFF);
  _state = WiFiState::WiFiOff;
  debugI("WiFi turned off");
}

void NetLink::_doConnect()
{
  _bootAutoConnectPending = false;
  _bootAutoConnectAt = 0;
  _stopLinkProbe();
  _resetScheduler();
  _attemptStartMs = 0;
  _retryConnectAt = 0;
  _state = WiFiState::WiFiConnecting;
  _connectInProgress = true;
  configureStationMode();
  WiFi.setSleep(_cb.isBleActive && _cb.isBleActive());

  std::vector<SavedWiFiNetwork> networks;
  _loadSavedNetworks(networks, true);
  if (networks.empty())
  {
    debugI("No WiFi credentials available for the scheduler.");
    _state = WiFiState::WiFiDisconnected;
    _connectInProgress = false;
    return;
  }

  debugI("Starting WiFi scheduler with %d candidate SSIDs.", networks.size());
  _startScan();
}

// Cycle the radio and leave it idle so the UI can drive WiFi.scanNetworks().
void NetLink::_doScanHandover()
{
  _bootAutoConnectPending = false;
  _bootAutoConnectAt = 0;
  _stopLinkProbe();
  _resetScheduler();
  _connectInProgress = false;
  _retryConnectAt = 0;
  _turnOnAfterMs = 0;

  WiFi.disconnect(true, true);
  WiFi.mode(WIFI_OFF);
  delay(100);
  configureStationMode();
  WiFi.setSleep(_cb.isBleActive && _cb.isBleActive());
  _state = WiFiState::WiFiDisconnected;
  _disconnectionStartTime = 0;

  _scanRadioHandedOver = true;
  debugI("WiFi radio handed to the UI scan flow");
}

void NetLink::_doDisconnect()
{
  _bootAutoConnectPending = false;
  _bootAutoConnectAt = 0;
  _stopLinkProbe();
  _resetScheduler();
  _connectInProgress = false;
  _retryConnectAt = 0;
  _turnOnAfterMs = 0; // FIX (B4): cancel any pending recovery power-on
  WiFi.disconnect(false, false);
  _state = WiFiState::WiFiDisconnected;
  _disconnectionStartTime = millis();
  _usingFactoryCreds = false;
  debugI("WiFi disconnected");
}

// =============================================================================
// Connection scheduler (mutex must be held)
// =============================================================================
//
// Stages:
//   1. _startScan() notifies a dedicated scan worker task which calls
//      WiFi.scanNetworks() and publishes the result.
//   2. _serviceScanIfReady() reads the result and builds an AttemptPlan:
//      for each saved SSID, the list of matching BSSIDs found in the scan,
//      sorted by remembered-good first then RSSI.
//   3. _startNextAttempt() picks the next BSSID and calls WiFi.begin().
//      Each BSSID is tried up to WIFI_BSSID_ATTEMPTS_PER_AP times.
//   4. _failCurrentAttempt() advances on failure (timeout, WL_CONNECT_FAILED,
//      WL_NO_SSID_AVAIL, or a STA_DISCONNECTED event during association).
//   5. When all candidates and SSIDs are exhausted, _doConnect() restarts the
//      full scheduler loop.
//

void NetLink::_resetScheduler()
{
  const bool scanWasPending = _scanPending;
  _plan.clear();
  _planIdx = 0;
  _candidateIdx = 0;
  _scanPending = false;
  _scanResultReady = false;
  _scanResult = WIFI_SCAN_FAILED;
  ++_scanRequestId; // Invalidate any in-flight worker result.
  _attemptDisconnectBaselineSeq = s_disconnectEventSeq.load(std::memory_order_relaxed);
  _attemptStartMs = 0;
  _nextAttemptAt = 0;
  if (!scanWasPending)
  {
    WiFi.scanDelete();
  }
}

bool NetLink::_ensureScanTaskStarted()
{
  if (_scanTask != nullptr)
    return true;

  const bool created = taskManager.createTaskPinnedToCore(
      _scanTaskEntry,
      "wifi_saved_scan",
      WIFI_SCAN_TASK_STACK_SIZE,
      this,
      WIFI_SCAN_TASK_PRIORITY,
      &_scanTask,
      WIFI_SCAN_TASK_CORE);
  if (!created)
  {
    _scanTask = nullptr;
    return false;
  }
  return true;
}

void NetLink::_scanTaskEntry(void *param)
{
  NetLink *self = static_cast<NetLink *>(param);
  FatalHandler::runGuardedTask("wifi_saved_scan", [self]()
                               {
    while (true)
    {
      taskManager.noteHeartbeat();

      uint32_t requestId = 0;
      if (xTaskNotifyWait(0, 0xFFFFFFFFu, &requestId, portMAX_DELAY) != pdTRUE)
        continue;

      taskManager.noteHeartbeat();
      self->_scanRadioBusy = true;
      const int8_t result = WiFi.scanNetworks();
      self->_scanRadioBusy = false;

      if (result == 0)
      {
        debugI("No networks found");
      }
      else if (result > 0)
      {
        debugD("Found %d networks:", result);
        debugD("%s", "");
        debugD("%s", "SSID                             | MAC Address       | RSSI");
        debugD("%s", "---------------------------------|-------------------|------");

        for (int i = 0; i < result; i++)
        {
          String ssid = WiFi.SSID(i);
          String bssid = WiFi.BSSIDstr(i);
          int32_t rssi = WiFi.RSSI(i);

          if (ssid.length() > 32)
            ssid = ssid.substring(0, 29) + "...";

          while (ssid.length() < 32)
            ssid += " ";

          debugD("%s", String(ssid + " | " + bssid + " | " + String(rssi) + " dBm").c_str());
        }
      }
      else
      {
        debugW("WiFi scan failed with result %d", result);
      }

      const bool currentRequest = (requestId == self->_scanRequestId);
      auto lock = FreeRtosRaii::tryLock(wifiLoopMutex(), pdMS_TO_TICKS(2000));
      if (lock)
      {
        if (currentRequest)
        {
          self->_scanResult = result;
          self->_scanCompletedRequestId = requestId;
          self->_scanResultReady = true;
        }
        else
        {
          debugD("Ignoring stale WiFi scan result for request %lu (current %lu)",
                 static_cast<unsigned long>(requestId),
                 static_cast<unsigned long>(self->_scanRequestId));
        }
      }
      else if (currentRequest)
      {
        self->_scanResult = result;
        self->_scanCompletedRequestId = requestId;
        __atomic_thread_fence(__ATOMIC_RELEASE);
        self->_scanResultReady = true;
      }
    } });
}

void NetLink::_scheduleConnectRetry(const char *reason, uint32_t delayMs)
{
  _connectInProgress = false;
  _scanPending = false;
  _scanResultReady = false;
  _attemptStartMs = 0;
  _nextAttemptAt = 0;
  _retryConnectAt = millis() + delayMs;
  if (_retryConnectAt == 0)
    _retryConnectAt = 1;
  WiFi.disconnect(false, false);
  debugW("%s Retrying WiFi connect loop in %lu ms.", reason,
         static_cast<unsigned long>(delayMs));
}

void NetLink::_startScan()
{
  _resetScheduler();
  debugI("Starting saved-network scan task.");

  if (!_ensureScanTaskStarted())
  {
    _scheduleConnectRetry("Failed to start scan task.", WIFI_SCAN_RETRY_MS);
    return;
  }

  _scanPending = true;
  _scanResultReady = false;
  _scanResult = WIFI_SCAN_FAILED;
  const uint32_t requestId = ++_scanRequestId;
  if (xTaskNotify(_scanTask, requestId, eSetValueWithOverwrite) != pdPASS)
  {
    _scheduleConnectRetry("Failed to notify scan task.", WIFI_SCAN_RETRY_MS);
  }
}

void NetLink::_serviceScanIfReady()
{
  if (!_scanPending || !_scanResultReady)
    return;

  _scanPending = false;
  _scanResultReady = false;
  const int8_t result = _scanResult;

  if (result < 0)
  {
    _scheduleConnectRetry("Saved-network scan failed.", WIFI_SCAN_RETRY_MS);
    return;
  }

  debugI("Saved-network scan completed with %d result(s).", result);

  if (!_buildPlanFromScan(result))
  {
    _scheduleConnectRetry("WiFi scan produced no usable attempts.", WIFI_CONNECT_RETRY_MS);
    return;
  }

  _logAttemptPlan();
  _startNextAttempt();
}

bool NetLink::_buildPlanFromScan(int8_t scanResult)
{
  std::vector<SavedWiFiNetwork> networks;
  if (!_loadSavedNetworks(networks) || networks.empty() || scanResult < 0)
  {
    WiFi.scanDelete();
    return false;
  }

  _plan.clear();
  _planIdx = 0;
  _candidateIdx = 0;

  bool anyCandidates = false;
  for (const SavedWiFiNetwork &net : networks)
  {
    AttemptPlan plan;
    plan.ssid = net.ssid;
    plan.password = net.password;
    plan.preferredBssid = net.lastSuccessfulBssid;

    for (int8_t i = 0; i < scanResult; ++i)
    {
      String ssidScan;
      int32_t rssiScan = 0;
      uint8_t secScan = 0;
      uint8_t *bssidScan = nullptr;
      int32_t channelScan = 0;
      WiFi.getNetworkInfo(i, ssidScan, secScan, rssiScan, bssidScan, channelScan);

      if (!bssidScan)
        continue;
      if (ssidScan != net.ssid)
        continue;
      if (secScan != WIFI_AUTH_OPEN && net.password.isEmpty())
        continue;

      bool dup = false;
      for (const auto &c : plan.candidates)
      {
        if (memcmp(c.bssid, bssidScan, 6) == 0)
        {
          dup = true;
          break;
        }
      }
      if (dup)
        continue;

      BssidCandidate cand;
      memcpy(cand.bssid, bssidScan, 6);
      cand.channel = channelScan;
      cand.rssi = rssiScan;
      plan.candidates.push_back(cand);
    }

    std::stable_sort(plan.candidates.begin(), plan.candidates.end(),
                     [&plan](const BssidCandidate &a, const BssidCandidate &b)
                     {
                       const bool aPref = !plan.preferredBssid.isEmpty() &&
                                          formatBssid(a.bssid).equalsIgnoreCase(plan.preferredBssid);
                       const bool bPref = !plan.preferredBssid.isEmpty() &&
                                          formatBssid(b.bssid).equalsIgnoreCase(plan.preferredBssid);
                       if (aPref != bPref)
                         return aPref;
                       return a.rssi > b.rssi;
                     });

    // Every SSID ends with a wildcard candidate (zero BSSID / channel 0) so
    // _startNextAttempt issues WiFi.begin(ssid, password) and the driver probes
    // actively: covers hidden SSIDs, channel changes, and missed scan sweeps.
    plan.candidates.push_back(BssidCandidate{});

    anyCandidates = true;
    debugI("Built BSSID queue for %s with %d candidate(s), last is wildcard.",
           plan.ssid.c_str(), plan.candidates.size());

    _plan.push_back(plan);
  }

  WiFi.scanDelete();
  return anyCandidates;
}

void NetLink::_logAttemptPlan() const
{
  if (_plan.empty())
    return;

  debugI("WiFi connect candidate list (%u SSID(s)):", static_cast<unsigned>(_plan.size()));
  for (size_t planIdx = 0; planIdx < _plan.size(); ++planIdx)
  {
    const AttemptPlan &p = _plan[planIdx];
    const char *passwordLabel = p.password.isEmpty() ? "(open)" : "(set)";
    const char *preferredLabel = p.preferredBssid.isEmpty() ? "(none)" : p.preferredBssid.c_str();
    debugI("  [%u] SSID: %s  password: %s  preferred BSSID: %s  (%u BSSID candidate(s))",
           static_cast<unsigned>(planIdx + 1),
           p.ssid.c_str(),
           passwordLabel,
           preferredLabel,
           static_cast<unsigned>(p.candidates.size()));

    for (size_t candIdx = 0; candIdx < p.candidates.size(); ++candIdx)
    {
      const BssidCandidate &c = p.candidates[candIdx];
      debugI("      [%u] BSSID %s  channel %ld  RSSI %d",
             static_cast<unsigned>(candIdx + 1),
             formatBssid(c.bssid).c_str(),
             static_cast<long>(c.channel),
             c.rssi);
    }
  }
}

bool NetLink::_startNextAttempt()
{
  while (_planIdx < _plan.size())
  {
    AttemptPlan &p = _plan[_planIdx];
    while (_candidateIdx < p.candidates.size())
    {
      BssidCandidate &c = p.candidates[_candidateIdx];
      if (c.attempts >= WIFI_BSSID_ATTEMPTS_PER_AP)
      {
        ++_candidateIdx;
        continue;
      }

      ++c.attempts;

      const uint8_t zeroBssid[6] = {0, 0, 0, 0, 0, 0};
      const bool wildcard = memcmp(c.bssid, zeroBssid, 6) == 0;

      if (wildcard)
      {
        debugI("Attempting SSID %s without BSSID pin (%d/%d)", p.ssid.c_str(), c.attempts, WIFI_BSSID_ATTEMPTS_PER_AP);
      }
      else
      {
        debugI("Attempting SSID %s via BSSID %s on channel %d (%d/%d, RSSI %d)", p.ssid.c_str(), formatBssid(c.bssid).c_str(), c.channel, c.attempts, WIFI_BSSID_ATTEMPTS_PER_AP, c.rssi);
      }

      const char *pw = p.password.isEmpty() ? nullptr : p.password.c_str();
      // Abort any previous attempt, then let its async STA_DISCONNECTED event
      // drain before baselining the event counter. Without the flush, the
      // aborted attempt's event lands after the baseline is captured and the
      // new attempt gets failed as "disconnected" mid-handshake.
      WiFi.disconnect(false, false);
      vTaskDelay(pdMS_TO_TICKS(WIFI_DISCONNECT_FLUSH_MS));
      _attemptDisconnectBaselineSeq = s_disconnectEventSeq.load(std::memory_order_relaxed);

      // Set the config without connecting so sae_pwe_h2e can be patched in
      // first. Arduino leaves it at 0 (hunt-and-peck only); APs in WPA3/WPA2
      // transition mode that require H2E then reject the SAE commit with
      // AUTH_FAIL even though the password is correct.
      if (wildcard)
        WiFi.begin(p.ssid.c_str(), pw, 0, nullptr, false);
      else
        WiFi.begin(p.ssid.c_str(), pw, c.channel, c.bssid, false);

      wifi_config_t cfg;
      if (esp_wifi_get_config(WIFI_IF_STA, &cfg) == ESP_OK)
      {
        cfg.sta.sae_pwe_h2e = WPA3_SAE_PWE_BOTH;
        esp_wifi_set_config(WIFI_IF_STA, &cfg);
      }

      const esp_err_t connectErr = esp_wifi_connect();
      if (connectErr != ESP_OK)
        debugW("esp_wifi_connect failed: %s", esp_err_to_name(connectErr));
      _attemptStartMs = millis();
      return true;
    }

    debugI("Exhausted BSSID queue for SSID %s.", p.ssid.c_str());
    ++_planIdx;
    _candidateIdx = 0;
  }

  _connectInProgress = false;
  _scanPending = false;
  debugI("Exhausted all WiFi candidates.");

  if (_sweepFailures < 255)
    ++_sweepFailures;
  const unsigned long delayMs = _sweepFailures <= 3 ? WIFI_RECONNECT_POWER_CYCLE_DELAY_MS
                                                     : WIFI_SWEEP_BACKOFF_MS;

  _doOff();
  _turnOnAfterMs = millis() + delayMs;
  if (_turnOnAfterMs == 0)
    _turnOnAfterMs = 1;
  debugW("All WiFi candidates exhausted (sweep %u). Restarting WiFi stack; reconnecting in %lu ms.",
         static_cast<unsigned>(_sweepFailures), delayMs);
  return false;
}

bool NetLink::_failCurrentAttempt(const char *reason)
{
  if (!_connectInProgress)
    return false;

  if (_planIdx < _plan.size() && _candidateIdx < _plan[_planIdx].candidates.size())
  {
    AttemptPlan &p = _plan[_planIdx];
    BssidCandidate &c = p.candidates[_candidateIdx];
    debugI("Failed SSID %s via BSSID %s attempt %d/%d: %s", p.ssid.c_str(), formatBssid(c.bssid).c_str(), c.attempts, WIFI_BSSID_ATTEMPTS_PER_AP, reason);

    if (c.attempts >= WIFI_BSSID_ATTEMPTS_PER_AP)
      ++_candidateIdx;
  }

  // Abort the failed attempt and back off before starting the next one;
  // _serviceConnectionAttempt() resumes the sweep when the deadline passes.
  WiFi.disconnect(false, false);
  _attemptStartMs = 0;
  _nextAttemptAt = millis() + WIFI_ATTEMPT_BACKOFF_MS;
  if (_nextAttemptAt == 0) // FIX (B5): keep 0 reserved as the "inactive" sentinel
    _nextAttemptAt = 1;
  return true;
}

void NetLink::_serviceConnectionAttempt()
{
  if (_state != WiFiState::WiFiConnecting)
    return;

  const unsigned long now = millis();
  if (!_connectInProgress)
  {
    if (_retryConnectAt != 0 && (int32_t)(now - _retryConnectAt) >= 0) // FIX (B5): wrap-safe
    {
      _retryConnectAt = 0;
      _doConnect();
    }
    return;
  }

  if (_scanPending)
  {
    _serviceScanIfReady();
    return;
  }

  // Backoff window between attempts (set by _failCurrentAttempt).
  if (_nextAttemptAt != 0)
  {
    if ((int32_t)(now - _nextAttemptAt) >= 0) // FIX (B5): wrap-safe
    {
      _nextAttemptAt = 0;
      _startNextAttempt();
    }
    return;
  }

  if (_plan.empty())
  {
    if (_retryConnectAt != 0 && (int32_t)(now - _retryConnectAt) < 0) // FIX (B5): wrap-safe
      return;

    // Defensive: if we ended up here without a plan or pending scan,
    // restart the scan.
    _startScan();
    return;
  }

  // WiFi.status() is sticky: it is only updated by events, never reset by
  // WiFi.begin()/disconnect(). A WL_CONNECT_FAILED or WL_NO_SSID_AVAIL left
  // over from the previous candidate would instantly fail every following
  // attempt in the sweep. Detect failure from the disconnect-event counter
  // instead — ESP-IDF emits exactly one STA_DISCONNECTED per failed attempt.
  const uint32_t seq = s_disconnectEventSeq.load(std::memory_order_relaxed);
  if (_attemptStartMs > 0 && seq > _attemptDisconnectBaselineSeq)
  {
    _attemptDisconnectBaselineSeq = seq;
    char reason[64];
    snprintf(reason, sizeof(reason), "Disconnected during attempt (reason %s)",
             wifiDisconnectReasonToString(
                 s_lastDisconnectReason.load(std::memory_order_relaxed)));
    _failCurrentAttempt(reason);
  }
}

// =============================================================================
// Status, timeouts, recovery (mutex must be held)
// =============================================================================

void NetLink::_refreshConnectionState()
{
  // An AUTH_EXPIRE deauth leaves WiFi.status() at WL_CONNECTED, and the core
  // auto-reconnect that normally hides that is disabled here. The GOT_IP /
  // STA_DISCONNECTED flag is the only signal that tracks every drop.
  const bool linkUp = WiFi.status() == WL_CONNECTED &&
                      s_staHasIp.load(std::memory_order_relaxed);

  if (linkUp)
  {
    if (_state != WiFiState::WiFiConnected)
    {
      const bool wasFactory = _isFactoryNetworkSsid(WiFi.SSID());
      _state = WiFiState::WiFiConnected;
      _timeConnectedMs = millis();
      _disconnectionStartTime = 0;
      _usingFactoryCreds = wasFactory;
      _connectInProgress = false;
      _sweepFailures = 0;
      _plan.clear();
      _planIdx = 0;
      _candidateIdx = 0;
      _scanPending = false;
      _nextAttemptAt = 0;

      debugI(wasFactory
                 ? "Successfully connected to factory network"
                 : "Connected to WiFi network");
      debugI("IP Address: %s", WiFi.localIP().toString().c_str());

      _touchLastConnected();
    }
  }
  else if (_state == WiFiState::WiFiConnected)
  {
    _state = WiFiState::WiFiDisconnected;
    _disconnectionStartTime = millis();
    _usingFactoryCreds = false;

    // Unexpected drop (deliberate disconnects go through _doDisconnect and
    // never reach this branch). With the core's auto-reconnect disabled,
    // nothing else restores the link until the 3-minute recovery radio cycle,
    // so queue a reconnect now. The fresh scan also picks the best AP, which
    // matters on multi-AP deployments after the previous AP steered us away.
    if (!(_cb.isCellularPreferred && _cb.isCellularPreferred()))
    {
      _pending |= PendingConnect;
      debugW("WiFi connection lost (reason %s); reconnecting now.",
             wifiDisconnectReasonToString(
                 s_lastDisconnectReason.load(std::memory_order_relaxed)));
    }
  }
}

void NetLink::_checkTimeouts()
{
  const unsigned long now = millis();

  if (_state == WiFiState::WiFiConnecting)
  {
    const bool attemptTimedOut = _connectInProgress && _attemptStartMs > 0 &&
                                 (now - _attemptStartMs >= CONNECT_TIMEOUT);
    if (attemptTimedOut)
    {
      _failCurrentAttempt("Connection attempt timed out");
    }
  }

  if (_state == WiFiState::WiFiDisconnected ||
      _state == WiFiState::WiFiConnecting ||
      _state == WiFiState::WiFiError)
  {
    if (_disconnectionStartTime == 0)
    {
      _disconnectionStartTime = now;
      debugI("Started tracking disconnection at %d", now);
    }
  }
  else if (_state == WiFiState::WiFiConnected || _state == WiFiState::WiFiOff)
  {
    _disconnectionStartTime = 0;
  }
}

void NetLink::_serviceDisconnectRecovery()
{
  const unsigned long now = millis();
  const bool disconnectedTooLong =
      _state == WiFiState::WiFiDisconnected &&
      _disconnectionStartTime > 0 &&
      now - _disconnectionStartTime > WIFI_DISCONNECT_RECOVERY_GRACE_MS;
  const bool connectingTooLong =
      _state == WiFiState::WiFiConnecting &&
      _connectInProgress &&
      _disconnectionStartTime > 0 &&
      now - _disconnectionStartTime > WIFI_CONNECTING_RECOVERY_GRACE_MS;

  if (disconnectedTooLong || connectingTooLong)
  {
    _doOff();
    _turnOnAfterMs = now + WIFI_RECONNECT_POWER_CYCLE_DELAY_MS;
    if (_turnOnAfterMs == 0)
      _turnOnAfterMs = 1;
    if (connectingTooLong)
      debugI("WiFi connecting state stuck too long. Cycling radio.");
    else
      debugI("WiFi disconnected for too long. Cycling radio.");
  }

  if (_turnOnAfterMs > 0 && (int32_t)(now - _turnOnAfterMs) > 0) // FIX (B5): wrap-safe
  {
    _turnOnAfterMs = 0;
    _doOn();
    debugI("WiFi turned back on after recovery delay.");
  }
}

void NetLink::_stopLinkProbe()
{
  if (_probeSession)
  {
    s_probeGeneration.fetch_add(1, std::memory_order_relaxed);
    esp_ping_stop(_probeSession);
    esp_ping_delete_session(_probeSession);
    _probeSession = nullptr;
  }
  _probeDeadline = 0;
}

void NetLink::_serviceLinkProbe()
{
  if (_state != WiFiState::WiFiConnected)
  {
    _stopLinkProbe();
    _probeFailStreak = 0;
    _probeNextAt = 0;
    _probeSupport = ProbeSupport::Unknown;
    return;
  }

  if (_probeSupport == ProbeSupport::Unsupported)
    return;

  const unsigned long now = millis();

  if (_probeSession)
  {
    if (!s_probeDone.load(std::memory_order_acquire) &&
        (int32_t)(now - _probeDeadline) < 0)
      return;

    const uint32_t replies = s_probeReplies.load(std::memory_order_relaxed);
    _stopLinkProbe();
    _probeNextAt = now + WIFI_LINK_PROBE_INTERVAL_MS;

    if (replies > 0)
    {
      _probeSupport = ProbeSupport::Supported;
      _probeFailStreak = 0;
      return;
    }

    // Silence from a gateway that has never answered means ICMP is filtered,
    // not that the link is dead.
    if (_probeSupport != ProbeSupport::Supported)
    {
      _probeSupport = ProbeSupport::Unsupported;
      debugI("Gateway does not answer ICMP; link probe off for this association.");
      return;
    }

    ++_probeFailStreak;
    debugW("Gateway probe got no reply (%u/%u).",
           static_cast<unsigned>(_probeFailStreak),
           static_cast<unsigned>(WIFI_LINK_PROBE_FAILURES));
    if (_probeFailStreak >= WIFI_LINK_PROBE_FAILURES)
    {
      _probeFailStreak = 0;
      debugE("Gateway unreachable while associated. Forcing reconnect.");
      requestSilentReconnect();
    }
    return;
  }

  if (_probeNextAt == 0)
  {
    _probeNextAt = now + WIFI_LINK_PROBE_SETTLE_MS;
    return;
  }
  if ((int32_t)(now - _probeNextAt) < 0)
    return;

  const IPAddress gateway = WiFi.gatewayIP();
  if (gateway == IPAddress(0, 0, 0, 0))
  {
    _probeNextAt = now + WIFI_LINK_PROBE_INTERVAL_MS;
    return;
  }

  esp_ping_config_t cfg = ESP_PING_DEFAULT_CONFIG();
  cfg.count = 3;
  cfg.interval_ms = 500;
  cfg.timeout_ms = 1000;
  cfg.data_size = 32;
  cfg.target_addr.type = ESP_IPADDR_TYPE_V4;
  cfg.target_addr.u_addr.ip4.addr = static_cast<uint32_t>(gateway);

  esp_ping_callbacks_t cbs = {};
  cbs.cb_args = reinterpret_cast<void *>(
      static_cast<uintptr_t>(s_probeGeneration.load(std::memory_order_relaxed)));
  cbs.on_ping_success = onProbeSuccess;
  cbs.on_ping_end = onProbeEnd;

  s_probeReplies.store(0, std::memory_order_relaxed);
  s_probeDone.store(false, std::memory_order_relaxed);

  if (esp_ping_new_session(&cfg, &cbs, &_probeSession) != ESP_OK ||
      esp_ping_start(_probeSession) != ESP_OK)
  {
    debugW("Gateway probe could not start.");
    _stopLinkProbe();
    _probeNextAt = now + WIFI_LINK_PROBE_INTERVAL_MS;
    return;
  }

  _probeDeadline = now + WIFI_LINK_PROBE_DEADLINE_MS;
}

void NetLink::_serviceBootAutoConnect()
{
  if (!_bootAutoConnectPending)
    return;
  if (_bootAutoConnectAt == 0)
    return;
  if (millis() < _bootAutoConnectAt)
    return;

  _bootAutoConnectPending = false;
  _bootAutoConnectAt = 0;
  _doConnect();
}

WiFiDetails NetLink::_buildStatus() const
{
  WiFiDetails d;
  d.state = _state;
  d.usingFactoryCreds = _usingFactoryCreds;

  switch (_state)
  {
  case WiFiState::WiFiOff:
    d.offMessage = "WiFi is turned off.";
    break;
  case WiFiState::WiFiConnected:
    d.ssid = _usingFactoryCreds ? "Factory network" : WiFi.SSID();
    d.ip = WiFi.localIP();
    d.timeConnected = millis() - _timeConnectedMs;
    d.rssi = WiFi.RSSI();
    break;
  case WiFiState::WiFiConnecting:
    d.offMessage = "Connecting to WiFi...";
    break;
  case WiFiState::WiFiDisconnected:
    d.offMessage = "WiFi is disconnected.";
    break;
  case WiFiState::WiFiError:
    // Reserved; not currently entered.
    break;
  }
  return d;
}

// =============================================================================
// Credential storage
// =============================================================================
//
// Saved networks live in LittleFS at WIFI_NETWORKS_FILE as JSON. Legacy
// credentials stored in the ESP-IDF NVS-backed wifi_config_t are migrated
// once on first boot then ignored.
//

bool NetLink::_loadSavedNetworks(std::vector<SavedWiFiNetwork> &out, bool includeFactory) const
{
  out.clear();
  SavedWiFiNetwork factoryNetwork;
  bool haveFactoryNetwork = false;
  char *raw = Files::getFileAsString(WIFI_NETWORKS_FILE);
  if (!raw)
  {
    if (includeFactory)
      _ensureFactoryNetwork(out);
    return !out.empty();
  }

  JsonDocument doc;
  DeserializationError err = deserializeJson(doc, raw);
  free(raw);

  if (err)
  {
    debugE("Failed to parse saved WiFi networks JSON");
    if (includeFactory)
      _ensureFactoryNetwork(out);
    return !out.empty();
  }

  JsonArray arr = doc["networks"].as<JsonArray>();
  if (arr.isNull())
  {
    if (includeFactory)
      _ensureFactoryNetwork(out);
    return !out.empty();
  }

  for (JsonObject obj : arr)
  {
    String ssid = obj["ssid"] | "";
    if (ssid.isEmpty())
      continue;

    SavedWiFiNetwork n;
    n.ssid = ssid;
    n.password = obj["password"] | "";
    n.lastConnectedUnix = obj["lastConnected"] | 0U;
    n.lastSuccessfulBssid = obj["lastSuccessfulBssid"] | "";
    n.hidden = obj["hidden"] | false;

    if (_isFactoryNetworkSsid(ssid))
    {
      factoryNetwork = n;
      haveFactoryNetwork = true;
      continue;
    }

    if (out.size() >= MAX_SAVED_NETWORKS)
      continue;
    out.push_back(n);
  }

  if (includeFactory)
  {
    if (haveFactoryNetwork)
    {
      factoryNetwork.ssid = _factorySsid;
      factoryNetwork.password = _factoryPassword;
      factoryNetwork.hidden = true;
      out.push_back(factoryNetwork);
    }
    else
    {
      _ensureFactoryNetwork(out);
    }
  }
  return !out.empty();
}

bool NetLink::_saveSavedNetworks(const std::vector<SavedWiFiNetwork> &networks) const
{
  std::vector<SavedWiFiNetwork> persisted;
  persisted.reserve(networks.size() + 1);

  for (const SavedWiFiNetwork &n : networks)
  {
    if (n.ssid.isEmpty() || _isFactoryNetworkSsid(n.ssid))
      continue;
    if (persisted.size() >= MAX_SAVED_NETWORKS)
      break;
    persisted.push_back(n);
  }

  std::vector<SavedWiFiNetwork> existing;
  SavedWiFiNetwork factoryNetwork;
  if (_loadSavedNetworks(existing, true))
  {
    for (const SavedWiFiNetwork &n : existing)
    {
      if (_isFactoryNetworkSsid(n.ssid))
      {
        factoryNetwork = n;
        break;
      }
    }
  }

  factoryNetwork.ssid = _factorySsid;
  factoryNetwork.password = _factoryPassword;
  factoryNetwork.hidden = true;
  persisted.push_back(factoryNetwork);

  JsonDocument doc;
  JsonArray arr = doc["networks"].to<JsonArray>();

  for (const SavedWiFiNetwork &n : persisted)
  {
    if (n.ssid.isEmpty())
      continue;
    JsonObject obj = arr.add<JsonObject>();
    obj["ssid"] = n.ssid;
    obj["password"] = n.password;
    if (n.lastConnectedUnix != 0U)
      obj["lastConnected"] = n.lastConnectedUnix;
    if (!n.lastSuccessfulBssid.isEmpty())
      obj["lastSuccessfulBssid"] = n.lastSuccessfulBssid;
    if (n.hidden)
      obj["hidden"] = true;
  }

  String s;
  serializeJson(doc, s);
  Files::writeToFile(WIFI_NETWORKS_FILE, s);
  return true;
}

void NetLink::_ensureFactoryNetwork(std::vector<SavedWiFiNetwork> &networks) const
{
  SavedWiFiNetwork factoryNetwork;
  factoryNetwork.ssid = _factorySsid;
  factoryNetwork.password = _factoryPassword;
  // Factory / commissioning APs are typically hidden so the scheduler must
  // probe for them rather than rely on passive scan results.
  factoryNetwork.hidden = true;
  networks.push_back(factoryNetwork);
}

void NetLink::_migrateLegacyCredentialsIfNeeded()
{
  char *raw = Files::getFileAsString(WIFI_NETWORKS_FILE);
  if (raw)
  {
    JsonDocument doc;
    const DeserializationError err = deserializeJson(doc, raw);
    free(raw);

    if (err)
    {
      debugE("Failed to parse saved WiFi networks JSON during startup check");
      return;
    }

    bool hasFactoryNetwork = false;
    JsonArray arr = doc["networks"].as<JsonArray>();
    if (!arr.isNull())
    {
      for (JsonObject obj : arr)
      {
        const String ssid = obj["ssid"] | "";
        if (_isFactoryNetworkSsid(ssid))
        {
          hasFactoryNetwork = true;
          break;
        }
      }
    }

    if (!hasFactoryNetwork)
    {
      std::vector<SavedWiFiNetwork> networks;
      _loadSavedNetworks(networks, false);
      _saveSavedNetworks(networks);
      debugI("Added factory network to saved WiFi list.");
    }
    return;
  }

  std::vector<SavedWiFiNetwork> networks;

  debugI("Checking legacy credentials");

  WiFi.mode(WIFI_STA);
  if (esp_wifi_set_storage(WIFI_STORAGE_FLASH) != ESP_OK)
  {
    debugE("Failed to select flash storage for legacy config");
    return;
  }

  wifi_config_t cfg{};
  if (esp_wifi_get_config(WIFI_IF_STA, &cfg) != ESP_OK)
  {
    debugE("Failed to read legacy config");
    return;
  }

  if (cfg.sta.ssid[0] == '\0')
    return;

  SavedWiFiNetwork n;
  n.ssid = String(reinterpret_cast<const char *>(cfg.sta.ssid));
  n.password = String(reinterpret_cast<const char *>(cfg.sta.password));
  networks.push_back(n);

  debugI("Migrating legacy credentials: %s", n.ssid.c_str());
  _saveSavedNetworks(networks);
  debugI("Migration complete.");
}

void NetLink::_touchLastConnected()
{
  const String ssid = WiFi.SSID();
  if (ssid.isEmpty())
    return;

  const String bssid = formatBssid(WiFi.BSSID());
  bool timeOk = false;
  const uint32_t ts = _cb.currentUnixTime ? _cb.currentUnixTime(timeOk) : 0;

  std::vector<SavedWiFiNetwork> networks;
  if (!_loadSavedNetworks(networks))
    return;

  bool changed = false;
  for (auto &n : networks)
  {
    if (n.ssid != ssid)
      continue;
    if (!bssid.isEmpty() && !n.lastSuccessfulBssid.equalsIgnoreCase(bssid))
    {
      n.lastSuccessfulBssid = bssid;
      changed = true;
    }
    if (timeOk && ts != 0U && n.lastConnectedUnix != ts)
    {
      n.lastConnectedUnix = ts;
      changed = true;
    }
    break;
  }
  if (changed)
    _saveSavedNetworks(networks);
}

bool NetLink::hasSavedCredentials() const
{
  std::vector<SavedWiFiNetwork> networks;
  return _loadSavedNetworks(networks, false);
}

std::vector<SavedWiFiNetwork> NetLink::getSavedNetworks() const
{
  std::vector<SavedWiFiNetwork> networks;
  _loadSavedNetworks(networks, false);
  return networks;
}

bool NetLink::saveCredentials(const char *ssid, const char *password, bool hidden)
{
  if (!ssid || strlen(ssid) == 0)
    return false;
  if (_isFactoryNetworkSsid(ssid))
    return false;

  std::vector<SavedWiFiNetwork> networks;
  _loadSavedNetworks(networks, false);

  const String target = ssid;
  uint32_t lastConn = 0;
  String lastBssid;

  networks.erase(std::remove_if(networks.begin(), networks.end(),
                                [&](const SavedWiFiNetwork &n)
                                {
                                  if (n.ssid == target)
                                  {
                                    lastConn = n.lastConnectedUnix;
                                    lastBssid = n.lastSuccessfulBssid;
                                    return true;
                                  }
                                  return false;
                                }),
                 networks.end());

  SavedWiFiNetwork n;
  n.ssid = ssid;
  n.password = password ? password : "";
  n.lastConnectedUnix = lastConn;
  n.lastSuccessfulBssid = lastBssid;
  n.hidden = hidden;
  networks.insert(networks.begin(), n);

  if (networks.size() > MAX_SAVED_NETWORKS)
    networks.resize(MAX_SAVED_NETWORKS);

  if (!_saveSavedNetworks(networks))
  {
    debugE("Failed to save WiFi networks JSON");
    return false;
  }

  if (auto lock = FreeRtosRaii::tryLock(wifiLoopMutex(), pdMS_TO_TICKS(3000)))
  {
    _resetScheduler();
    _sweepFailures = 0;

    const bool skipReconnect = (_cb.isCellularPreferred && _cb.isCellularPreferred());

    if (!skipReconnect && !_scanInProgress &&
        _state != WiFiState::WiFiOff && !WiFi.isConnected())
    {
      debugI("Restarting WiFi connect loop after new credentials.");
      _doConnect();
    }
  }
  else
  {
    debugE("saveCredentials: mutex timeout; will refresh on next connect.");
  }
  return true;
}

bool NetLink::forgetNetwork(const char *ssid)
{
  if (!ssid || strlen(ssid) == 0)
    return false;
  if (_isFactoryNetworkSsid(ssid))
    return false;

  std::vector<SavedWiFiNetwork> networks;
  _loadSavedNetworks(networks, false);
  const String target = ssid;
  const size_t before = networks.size();

  networks.erase(std::remove_if(networks.begin(), networks.end(),
                                [&](const SavedWiFiNetwork &n)
                                { return n.ssid == target; }),
                 networks.end());

  if (networks.size() == before)
    return false;

  _saveSavedNetworks(networks);

  const bool wasConnected = WiFi.isConnected() && WiFi.SSID() == target;

  if (auto lock = FreeRtosRaii::tryLock(wifiLoopMutex(), pdMS_TO_TICKS(3000)))
  {
    _resetScheduler();
    if (wasConnected)
    {
      _doDisconnect();
      if (!networks.empty())
      {
        _pending |= PendingConnect;
      }
    }
  }
  else
  {
    debugE("forgetNetwork: mutex timeout.");
  }
  return true;
}

NetLink netLink;
