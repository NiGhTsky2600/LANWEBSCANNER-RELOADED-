from modules import wifi_fake_detector as wifi

EN_SAMPLE = """Interface name : Wi-Fi
There are 4 networks currently visible.

SSID 1 : HomeNet
    Network type            : Infrastructure
    Authentication          : WPA2-Personal
    Encryption              : CCMP
    BSSID 1                 : aa:bb:cc:dd:ee:01
         Signal             : 85%
    BSSID 2                 : aa:bb:cc:dd:ee:02
         Signal             : 80%

SSID 2 : CafeOpen
    Network type            : Infrastructure
    Authentication          : Open
    Encryption              : None
    BSSID 1                 : 10:20:30:40:50:60
         Signal             : 60%

SSID 3 : OfficeWiFi
    Network type            : Infrastructure
    Authentication          : WPA2-Personal
    Encryption              : CCMP
    BSSID 1                 : 00:11:22:33:44:55
         Signal             : 90%

SSID 4 : OfficeWiFi
    Network type            : Infrastructure
    Authentication          : Open
    Encryption              : None
    BSSID 1                 : 66:77:88:99:aa:bb
         Signal             : 40%
"""

DE_SAMPLE = """Schnittstellenname : WLAN
Es sind 2 Netzwerke aktuell sichtbar.

SSID 1 : Heimnetz
    Netzwerktyp            : Infrastruktur
    Authentifizierung      : WPA2-Personal
    Verschlüsselung        : CCMP
    BSSID 1                : aa:bb:cc:dd:ee:01
         Signal            : 85%

SSID 2 : KostenlosesNetz
    Netzwerktyp            : Infrastruktur
    Authentifizierung      : Offen
    Verschlüsselung        : Keine
    BSSID 1                : 10:20:30:40:50:60
         Signal            : 60%
"""

FR_SAMPLE = """Nom de l'interface : Wi-Fi
5 reseaux actuellement visibles.

SSID 1 : ReseauMaison
    Type de reseau            : Infrastructure
    Authentification          : WPA2-Personnel
    Chiffrement               : CCMP
    BSSID 1                   : aa:bb:cc:dd:ee:01
         Signal               : 85%

SSID 2 : WifiOuvert
    Type de reseau            : Infrastructure
    Authentification          : Ouvert
    Chiffrement               : Aucun
    BSSID 1                   : 10:20:30:40:50:60
         Signal               : 60%
"""

SAME_BSSID_EVIL_TWIN_CANDIDATE = """SSID 1 : HotelGuest
    Authentication          : WPA2-Personal
    BSSID 1                 : 00:11:22:33:44:55

SSID 2 : HotelGuest
    Authentication          : WPA3-Personal
    BSSID 1                 : 00:11:22:33:44:55
"""

MISSING_BSSID_CANDIDATE = """SSID 1 : MysteryNet
    Authentication          : WPA2-Personal

SSID 2 : MysteryNet
    Authentication          : Open
"""

MULTI_AP_SAME_AUTH = """SSID 1 : CompanyNet
    Authentication          : WPA2-Personal
    BSSID 1                 : 00:11:22:33:44:55

SSID 2 : CompanyNet
    Authentication          : WPA2-Personal
    BSSID 1                 : 66:77:88:99:aa:bb
"""


class TestParseNetworks:
    def test_english_output(self):
        networks = wifi.parse_networks(EN_SAMPLE)
        assert len(networks) == 4
        assert networks[0]["ssid"] == "HomeNet"
        assert networks[0]["auth"] == "WPA2-Personal"
        assert networks[0]["bssids"] == [
            "aa:bb:cc:dd:ee:01",
            "aa:bb:cc:dd:ee:02",
        ]
        assert networks[1]["ssid"] == "CafeOpen"
        assert networks[1]["auth"] == "Open"
        assert networks[3]["auth"] == "Open"

    def test_german_output(self):
        networks = wifi.parse_networks(DE_SAMPLE)
        assert len(networks) == 2
        assert networks[0]["ssid"] == "Heimnetz"
        assert networks[0]["auth"] == "WPA2-Personal"
        assert networks[0]["bssids"] == ["aa:bb:cc:dd:ee:01"]
        assert networks[1]["auth"] == "Offen"

    def test_french_output(self):
        networks = wifi.parse_networks(FR_SAMPLE)
        assert len(networks) == 2
        assert networks[0]["ssid"] == "ReseauMaison"
        assert networks[0]["auth"] == "WPA2-Personnel"
        assert networks[1]["auth"] == "Ouvert"

    def test_empty_output(self):
        assert wifi.parse_networks("") == []

    def test_unknown_auth_when_no_label_matched(self):
        block = "BSSID 1 : aa:bb:cc:dd:ee:01\n"
        assert wifi.extract_auth(block) == wifi.UNKNOWN_AUTH


class TestOpenDetection:
    def test_open_flagged(self):
        issues, notes = wifi.detect_suspicious(wifi.parse_networks(EN_SAMPLE))
        assert any("OPEN" in i and "CafeOpen" in i for i in issues)

    def test_localized_open_flagged(self):
        issues, _ = wifi.detect_suspicious(wifi.parse_networks(DE_SAMPLE))
        assert any("OPEN" in i for i in issues)
        issues, _ = wifi.detect_suspicious(wifi.parse_networks(FR_SAMPLE))
        assert any("OPEN" in i for i in issues)


class TestEvilTwinHeuristic:
    def test_different_auth_different_bssid_is_suspicious(self):
        issues, notes = wifi.detect_suspicious(wifi.parse_networks(EN_SAMPLE))
        combined = " ".join(issues)
        assert "OfficeWiFi" in combined
        assert "evil twin" in combined
        assert notes == []

    def test_different_auth_same_bssid_not_suspicious(self):
        issues, notes = wifi.detect_suspicious(
            wifi.parse_networks(SAME_BSSID_EVIL_TWIN_CANDIDATE)
        )
        assert not any("evil twin" in i for i in issues)
        assert any("same access point" in n for n in notes)

    def test_missing_bssid_not_flagged_but_noted(self):
        issues, notes = wifi.detect_suspicious(
            wifi.parse_networks(MISSING_BSSID_CANDIDATE)
        )
        assert not any("evil twin" in i for i in issues)
        assert any("BSSID info is unavailable" in n for n in notes)

    def test_multi_ap_same_auth_not_suspicious(self):
        issues, notes = wifi.detect_suspicious(wifi.parse_networks(MULTI_AP_SAME_AUTH))
        assert issues == []
        assert notes == []

    def test_multiple_duplicates_all_reported(self):
        three_auths = """SSID 1 : DupNet
    Authentication          : WPA2-Personal
    BSSID 1                 : 00:11:22:33:44:55

SSID 2 : DupNet
    Authentication          : Open
    BSSID 1                 : 66:77:88:99:aa:bb

SSID 3 : DupNet
    Authentication          : WEP
    BSSID 1                 : cc:dd:ee:ff:00:11
"""
        issues, _ = wifi.detect_suspicious(wifi.parse_networks(three_auths))
        evil_twins = [i for i in issues if "evil twin" in i]
        assert len(evil_twins) == 3  # every auth pair is a distinct evil-twin candidate
        assert any("OPEN" in i for i in issues)