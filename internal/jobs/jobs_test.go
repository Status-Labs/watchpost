package jobs

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAuthorized(t *testing.T) {
	good := strings.Repeat("s", 32)
	tests := []struct {
		name, secret, header string
		want                 bool
	}{
		{"right secret", good, "Bearer " + good, true},
		{"wrong secret", good, "Bearer " + strings.Repeat("x", 32), false},
		{"no header", good, "", false},
		{"missing scheme", good, good, false},
		{"unset secret", "", "Bearer ", false},
		{"weak secret", "dev-cron-secret", "Bearer dev-cron-secret", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/api/cron/x", nil)
			r.Header.Set("Authorization", tt.header)
			if got := Authorized(r, tt.secret); got != tt.want {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestNext(t *testing.T) {
	j := Job{Every: 15 * time.Minute, Offset: 2 * time.Minute}
	for now, want := range map[string]string{"10:00": "10:02", "10:02": "10:17", "10:16": "10:17", "23:50": "00:02"} {
		at, _ := time.Parse("15:04", now)
		if got := j.next(at).Format("15:04"); got != want {
			t.Errorf("next(%s) = %s, want %s", now, got, want)
		}
	}
}
