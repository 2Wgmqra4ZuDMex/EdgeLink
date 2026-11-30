package porthop

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestParseAndFormat(t *testing.T) {
	if got, err := Parse("   "); err != nil || got != nil {
		t.Fatalf("empty Parse = (%v, %v), want (nil, nil)", got, err)
	}

	ranges, err := Parse("20000:30000, 40000-50000, 60000")
	if err != nil {
		t.Fatalf("Parse valid: %v", err)
	}
	want := []Range{
		{Start: 20000, End: 30000},
		{Start: 40000, End: 50000},
		{Start: 60000, End: 60000},
	}
	if !reflect.DeepEqual(ranges, want) {
		t.Fatalf("Parse = %+v, want %+v", ranges, want)
	}

	if dash := FormatDash(ranges); dash != "20000-30000,40000-50000,60000" {
		t.Fatalf("FormatDash = %q", dash)
	}

	sb := FormatSingBox(ranges)
	wantSB := []string{"20000:30000", "40000:50000", "60000:60000"}
	if !reflect.DeepEqual(sb, wantSB) {
		t.Fatalf("FormatSingBox = %v, want %v", sb, wantSB)
	}

	invalid := []string{
		"0-100",
		"100-70000",
		"30000-20000",
		"20000,",
		",20000",
		"abc",
		"1-2-3",
	}
	for _, spec := range invalid {
		if _, err := Parse(spec); err == nil {
			t.Errorf("Parse(%q) expected error, got nil", spec)
		}
	}
}

func TestParseHopIntervalSec(t *testing.T) {
	cases := []struct {
		in      any
		want    int
		wantErr bool
	}{
		{nil, 0, false},
		{"", 0, false},
		{0, 0, false},
		{30, 30, false},
		{float64(45), 45, false},
		{json.Number("60"), 60, false},
		{"30s", 30, false},
		{"2m", 120, false},
		{"3", 0, true},
		{"4s", 0, true},
		{-5, 0, true},
		{"500ms", 0, true},
		{"not-a-duration", 0, true},
	}
	for _, tc := range cases {
		got, err := ParseHopIntervalSec(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("ParseHopIntervalSec(%v) expected error", tc.in)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("ParseHopIntervalSec(%v) = (%d, %v), want (%d, nil)", tc.in, got, err, tc.want)
		}
	}
}
