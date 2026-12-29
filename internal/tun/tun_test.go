package tun

import "testing"

func TestValidateName(t *testing.T) {
	valid := []string{"masq0001", "tun0", "wg-0", "eth0_1", "abcdefghijklmno"}
	for _, name := range valid {
		if err := ValidateName(name); err != nil {
			t.Errorf("ValidateName(%q) unexpected error: %v", name, err)
		}
	}

	invalid := []string{
		"",
		".",
		"..",
		"-tun0",
		"a/b",
		"a:b",
		"a%b",
		"a b",
		"a\tb",
		"a*b",
		"a?b",
		`a"b`,
		`a\b`,
		"abcdefghijklmnop", // 16 bytes
		"tun\x00",
		"tun\u00e9",
	}
	for _, name := range invalid {
		if err := ValidateName(name); err == nil {
			t.Errorf("ValidateName(%q) expected error, got nil", name)
		}
	}
}
