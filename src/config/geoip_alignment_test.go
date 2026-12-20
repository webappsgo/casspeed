package config

import "testing"

func TestGeoIPContentRestrictionsUseRegisteredStableResourceTypes(t *testing.T) {
	for _, test := range []struct {
		name    string
		id      string
		wantErr bool
	}{
		{name: "registered speed test", id: "speedtest:result-primary-key"},
		{name: "unregistered type", id: "profile:mutable-slug", wantErr: true},
		{name: "uppercase type", id: "Speedtest:result-primary-key", wantErr: true},
		{name: "missing canonical id", id: "speedtest:", wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			configuration := GeoIPConfig{ContentRestrictions: map[string][]string{"US": {test.id}}}
			err := validateGeoIPConfig(&configuration)
			if (err != nil) != test.wantErr {
				t.Fatalf("validateGeoIPConfig() error = %v, wantErr %t", err, test.wantErr)
			}
		})
	}
}

func TestGeoIPPresetRejectsNullCountryList(t *testing.T) {
	configuration := GeoIPConfig{Presets: map[string][]string{"empty": nil}}
	if err := validateGeoIPConfig(&configuration); err == nil {
		t.Fatal("validateGeoIPConfig() accepted a null preset country list")
	}
}
