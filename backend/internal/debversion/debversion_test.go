package debversion

import "testing"

func TestCompareFollowsDpkg(t *testing.T) {
	less := [][2]string{
		{"1.0", "1.1"}, {"1.0-1", "1.0-2"}, {"1.0~rc1", "1.0"}, {"1.0", "1.0+deb13u1"},
		{"7:7.1.5-0+deb13u1", "7:7.1.6-0+deb13u1"}, {"2.10-24", "2:2.10-24+deb13u1"},
		{"6.12.118-1", "6.12.121-1"}, {"6.12.9-1", "6.12.10-1"}, {"1.0a", "1.0b"}, {"1:0.1", "2:0.0"},
		{"1.0~~", "1.0~"}, {"3.5.1-1", "3.5.4-1"},
	}
	for _, c := range less {
		if Compare(c[0], c[1]) >= 0 || Compare(c[1], c[0]) <= 0 {
			t.Errorf("%s should sort before %s", c[0], c[1])
		}
	}
	for _, v := range []string{"1.0-1", "7:7.1.6-0+deb13u1", "0:1.0"} {
		if Compare(v, v) != 0 {
			t.Errorf("%s != itself", v)
		}
	}
	if Compare("0:1.0", "1.0") != 0 {
		t.Error("an explicit zero epoch equals none")
	}
}
