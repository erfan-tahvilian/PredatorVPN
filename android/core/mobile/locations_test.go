// SPDX-License-Identifier: GPL-3.0-or-later
package mobile

import "testing"

func TestLocationPreferencesAndCandidateScope(t *testing.T) {
	de := object{"id": "DE/berlin/a:443", "code": "DE", "cityCode": "berlin"}
	peer := object{"id": "DE/berlin/b:443", "code": "DE", "cityCode": "berlin"}
	other := object{"id": "DE/frankfurt/c:443", "code": "DE", "cityCode": "frankfurt"}
	gb := object{"id": "GB/london/d:443", "code": "GB", "cityCode": "london"}
	rec := object{"id": "REC/anycast/e:443", "code": "REC", "cityCode": "anycast"}
	servers := []object{de, peer, other, gb, rec}
	s := defaults()
	normalizeLocationPreferences(s)
	if err := changeLocationPreferences(s, servers, "favorite", "DE/berlin"); err != nil || !hasLocation(list(s, "favoriteLocations"), locationKey(peer)) {
		t.Fatal("favorite", err)
	}
	recordRecentLocation(s, de)
	recordRecentLocation(s, peer)
	recordRecentLocation(s, rec)
	if len(list(s, "recentLocations")) != 1 {
		t.Fatal("recent deduplication")
	}
	if err := changeLocationPreferences(s, servers, "countries", []any{"GB"}); err != nil {
		t.Fatal(err)
	}
	selected := orderedLocationCandidates(servers, s, object{}, millis())
	if len(selected) != 1 || str(selected[0], "code") != "GB" {
		t.Fatal("preferred country scope", selected)
	}
	if len(orderedLocationCandidates([]object{de, rec}, s, object{}, millis())) != 0 {
		t.Fatal("unexpected fallback")
	}
	s["serverId"] = str(de, "id")
	selected = orderedLocationCandidates([]object{peer, other, gb}, s, object{}, millis())
	if len(selected) != 1 || str(selected[0], "id") != str(peer, "id") {
		t.Fatal("rotated endpoint scope", selected)
	}
}
