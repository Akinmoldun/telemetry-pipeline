package envelope

import (
	"testing"
)

func FuzzDecode(f *testing.F) {
	f.Add([]byte(`{"version":1,"event_id":"11111111-2222-3333-4444-555555555555","device_id":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","key_id":"k1","seq":1,"recorded_at":"2026-12-31T10:00:00Z","type":"gps.fix","payload":{"lat":1}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		e, err := Decode(data)
		if err != nil {
			return
		}
		// should not panic on validate/canonical
		_ = e.Validate()
		_, _ = e.CanonicalBytes()
	})
}
