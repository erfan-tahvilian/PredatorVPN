// SPDX-License-Identifier: GPL-3.0-or-later
package mobile

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestPortableBackupRoundtripAndMerge(t *testing.T) {
	h := &testHost{}
	b := NewBackend(h, "{}")
	b.accounts = []object{{"id": "existing", "email": "one@example.test", "auth": object{"access_token": "private-token"}, "status": "ready"}}
	b.activeAccountID = "existing"
	b.auth = obj(b.accounts[0], "auth")
	b.settings["proxyOnly"] = true
	password := "fixture passphrase not a real secret"
	encoded, err := b.exportPortableBackup(password, true, "name-desc")
	if err != nil {
		t.Fatal(err)
	}
	packet, _ := base64.StdEncoding.DecodeString(encoded)
	if bytes.Contains(packet, []byte("one@example.test")) {
		t.Fatal("unencrypted account")
	}
	payload, err := decryptPortableBackup(packet, password)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(payload)
	if strings.Contains(string(raw), "private-token") || strings.Contains(string(raw), "proxyOnly") {
		t.Fatal("secret or routing settings exported")
	}
	obj(payload, "settings")["theme"] = "dark"
	payload["accounts"] = []any{"ONE@example.test", "two@example.test"}
	packet, err = encryptPortableBackup(payload, password)
	if err != nil {
		t.Fatal(err)
	}
	encoded = base64.StdEncoding.EncodeToString(packet)
	preview, err := b.restorePortableBackup(encoded, password, false)
	if err != nil || num(preview, "added") != 1 || len(b.accounts) != 1 {
		t.Fatal(preview, err)
	}
	h.fail = true
	if _, err = b.restorePortableBackup(encoded, password, true); err == nil || len(b.accounts) != 1 || str(b.settings, "theme") == "dark" {
		t.Fatal("failed commit mutated profile")
	}
	h.fail = false
	result, err := b.restorePortableBackup(encoded, password, true)
	if err != nil || num(result, "added") != 1 || len(b.accounts) != 2 || b.activeAccountID != "existing" || str(b.auth, "access_token") != "private-token" || !yes(b.settings, "proxyOnly") || str(b.settings, "theme") != "dark" || b.accounts[1]["auth"] != nil {
		t.Fatal(result, err)
	}
	packet[len(packet)-1] ^= 1
	if _, err = decryptPortableBackup(packet, password); err == nil {
		t.Fatal("tampered backup accepted")
	}
}
func TestPortableBackupRejectsUnsafeFields(t *testing.T) {
	b := NewBackend(&testHost{}, "{}")
	settings := object{}
	for _, k := range backupKeys {
		settings[k] = b.settings[k]
	}
	settings["locationSort"] = "ping-asc"
	payload := object{"schema": 1, "settings": settings, "accounts": []any{}}
	settings["proxyOnly"] = true
	if _, err := parsePortableBackup(payload); err == nil {
		t.Fatal("routing field accepted")
	}
	delete(settings, "proxyOnly")
	settings["favoriteLocations"] = []any{"invalid"}
	if _, err := parsePortableBackup(payload); err == nil {
		t.Fatal("invalid location accepted")
	}
}

func TestPortableBackupDesktopFixture(t *testing.T) {
	raw, err := os.ReadFile("../../../tests/fixtures/portable-backup-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Password, Encoded string
		Payload           object
	}
	if err = json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	packet, err := base64.StdEncoding.DecodeString(fixture.Encoded)
	if err != nil {
		t.Fatal(err)
	}
	got, err := decryptPortableBackup(packet, fixture.Password)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := json.Marshal(fixture.Payload)
	actual, _ := json.Marshal(got)
	if !bytes.Equal(want, actual) {
		t.Fatal("Desktop fixture differs from Go payload")
	}
}
