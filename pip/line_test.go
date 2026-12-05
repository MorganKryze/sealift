package pip

import "testing"

func TestSameLine(t *testing.T) {
	for _, tc := range []struct {
		name     string
		from, to string
		want     bool
	}{
		{"keeps 2.31.0 and 2.32.3 on one line", "2.31.0", "2.32.3", true},
		{"leaves the line from 1.26.20 to 2.2.3", "1.26.20", "2.2.3", false},
		{"keeps a date-like version on its line from 2023.7.22 to 2024.8.30", "2023.7.22", "2024.8.30", true},
		{"leaves the line when the epoch differs", "1!1.0", "1.0", false},
		{"leaves the line when the epoch differs on a date-like version", "1!2023.7.22", "2024.8.30", false},
		{"keeps 0.21 and 0.33 on one line", "0.21", "0.33", true},
		{"leaves the line for a string that is not a version", "2.31.0", "latest", false},
		{"leaves the line from 100.1 to 101.0", "100.1", "101.0", false},
		{"reads a leading v as no version, as CompareVersions does", "v2.0", "2.1", false},
		{"reads surrounding spaces as no version, as CompareVersions does", " 2.0", "2.1", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := SameLine(tc.from, tc.to); got != tc.want {
				t.Errorf("SameLine(%q, %q) = %t, want %t", tc.from, tc.to, got, tc.want)
			}
		})
	}
}

func TestSameMinor(t *testing.T) {
	for _, tc := range []struct {
		name     string
		from, to string
		want     bool
	}{
		{"reads 1.11 and 1.11.29 as the same minor", "1.11", "1.11.29", true},
		{"reads 2 and 2.0.1 as the same minor", "2", "2.0.1", true},
		{"reads 1.11.29 and 1.12.0 as other minors", "1.11.29", "1.12.0", false},
		{"reads 1.11 and 2.11 as other minors", "1.11", "2.11", false},
		{"reads other epochs as other minors", "1!1.11", "1.11.29", false},
		{"reads a string that is not a version as another minor", "1.11", "latest", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := SameMinor(tc.from, tc.to); got != tc.want {
				t.Errorf("SameMinor(%q, %q) = %t, want %t", tc.from, tc.to, got, tc.want)
			}
		})
	}
}

func TestSameLineAgreesWithTheMajorJumpRule(t *testing.T) {
	t.Run("agrees with the major-jump rule on every case of its table", func(t *testing.T) {
		// The major-jump signal's table, where true means the move leaves the major.
		cases := []struct {
			from, to string
			jump     bool
		}{
			{"4.2.16", "5.1.4", true},
			{"1.26.4", "2.1.3", true},
			{"2023.11.17", "2024.8.30", false},
			{"0.19", "0.20", false},
			{"3.1.3", "3.1.5", false},
			{"1!1.0", "2.0", true},
			{"1!2.0", "2.0", true},
			{"1!1.0", "1!1.5", false},
			{"v2.0", "2.1", true},
			{"3.1.4", "3.1.4", false},
			{"999.1", "1000.1", false},
		}
		for _, c := range cases {
			if got := SameLine(c.from, c.to); got != !c.jump {
				t.Errorf("SameLine(%q, %q) = %t, want %t", c.from, c.to, got, !c.jump)
			}
		}
	})
}

func TestSameLineReadsAVersionAsCompareVersionsDoes(t *testing.T) {
	t.Run("answers false for every string CompareVersions sorts below the versions", func(t *testing.T) {
		for _, v := range []string{"v2.0", " 2.0", "2.0 ", "V2.0", "2.0+local", "latest", ""} {
			if CompareVersions(v, "0") >= 0 {
				t.Fatalf("CompareVersions(%q, 0) reads %q as a version", v, v)
			}
			if SameLine(v, v) || SameMinor(v, v) {
				t.Errorf("SameLine or SameMinor reads %q as a version", v)
			}
		}
	})
}

func FuzzSameLine(f *testing.F) {
	for _, seed := range [][2]string{
		{"2.31.0", "2.32.3"}, {"2023.7.22", "2024.8.30"}, {"1!1.0", "1.0"},
		{"100.1", "101.0"}, {"v2.0", "2.1"}, {"1.0rc1", "1.0.post2.dev3"}, {"", "0"},
	} {
		f.Add(seed[0], seed[1])
	}
	f.Fuzz(func(t *testing.T, a, b string) {
		line, minor := SameLine(a, b), SameMinor(a, b)
		if minor != SameMinor(b, a) {
			t.Errorf("SameMinor(%q, %q) = %t, reversed %t", a, b, minor, !minor)
		}
		if line != SameLine(b, a) {
			t.Errorf("SameLine(%q, %q) = %t, reversed %t", a, b, line, !line)
		}
		if minor && !line {
			t.Errorf("SameMinor(%q, %q) holds outside the line", a, b)
		}
		if (line || minor) && (!IsExactVersion(a) || !IsExactVersion(b)) {
			t.Errorf("SameLine(%q, %q) holds for a string that is not a version", a, b)
		}
	})
}
