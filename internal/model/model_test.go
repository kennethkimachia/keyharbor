package model

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kennethkimachia/keyharbor/internal/secret"
)

var (
	day1 = time.Date(2026, 1, 1, 9, 0, 0, 0, time.UTC)
	day2 = day1.AddDate(0, 0, 1)
)

func sample(t *testing.T) *Project {
	t.Helper()
	p, err := NewProject("demo-shop")
	if err != nil {
		t.Fatal(err)
	}
	p.Notes = "Line one\nline two"
	p.UpdatedAt = day1
	p.SetDeployment(Deployment{"vercel", "https://demo-shop.example", "live"})
	p.Set(Production, "PAYSTACK_KEY", Variable{Value: secret.New("FAKE_paystack_key_123"), Service: "paystack", DashboardURL: "https://dashboard.example/keys"}, day1)
	p.Set(Development, "EMPTY", Variable{}, day1)
	return p
}

func TestEncodeRoundTrip(t *testing.T) {
	p := sample(t)
	data, err := Encode(p)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Decode(append(data, []byte("  \n ")...)) // Padding is allowed.
	if err != nil {
		t.Fatal(err)
	}
	if d := Diff(p, got); d.Kind != Unchanged {
		t.Errorf("round trip changed the project: %+v", d)
	}
	if got.ID != p.ID || !got.UpdatedAt.Equal(p.UpdatedAt) {
		t.Error("round trip changed the ID or date")
	}
}

func TestDecodeRefusesBadInputWithoutQuotingIt(t *testing.T) {
	good, err := Encode(sample(t))
	if err != nil {
		t.Fatal(err)
	}
	edit := func(change func(m map[string]any)) []byte {
		var m map[string]any
		if err := json.Unmarshal(good, &m); err != nil {
			t.Fatal(err)
		}
		change(m)
		out, _ := json.Marshal(m)
		return out
	}
	for name, data := range map[string][]byte{
		"not json":       []byte("FAKE_secret"),
		"no schema":      edit(func(m map[string]any) { delete(m, "schema") }),
		"unknown field":  edit(func(m map[string]any) { m["FAKE_secret"] = 1 }),
		"wrong type":     edit(func(m map[string]any) { m["name"] = []string{"FAKE_secret"} }),
		"trailing data":  append(bytes.Clone(good), "{}"...),
		"bad id":         edit(func(m map[string]any) { m["id"] = "../../FAKE_secret" }),
		"escape in name": edit(func(m map[string]any) { m["name"] = "FAKE_secret\x1b[2J" }),
		"unknown env":    edit(func(m map[string]any) { m["environments"] = map[string]any{"FAKE_secret": map[string]any{}} }),
		"javascript link": edit(func(m map[string]any) {
			m["deployments"] = []Deployment{{Platform: "x", URL: "javascript:FAKE_secret"}}
		}),
		"bad variable name": edit(func(m map[string]any) {
			m["environments"] = map[string]any{"preview": map[string]any{"FAKE_secret=": map[string]any{"value": "x", "created_at": day1}}}
		}),
	} {
		_, err := Decode(data)
		if err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), "FAKE") {
			t.Errorf("%s: the error quotes the input: %v", name, err)
		}
	}
	if _, err := Decode(edit(func(m map[string]any) { m["schema"] = SchemaVersion + 1 })); !errors.Is(err, ErrTooNew) {
		t.Errorf("newer schema: got %v, want ErrTooNew", err)
	}
}

func TestSetTracksDatesAndKeepsContext(t *testing.T) {
	p := sample(t)
	if kind := p.Set(Production, "PAYSTACK_KEY", Variable{Value: secret.New("FAKE_paystack_key_123")}, day2); kind != Unchanged {
		t.Errorf("same value: %s, want unchanged", kind)
	}
	if kind := p.Set(Production, "PAYSTACK_KEY", Variable{Value: secret.New("FAKE_new")}, day2); kind != Updated {
		t.Errorf("new value: %s, want updated", kind)
	}
	v := p.Environments[Production]["PAYSTACK_KEY"]
	if !v.CreatedAt.Equal(day1) || !v.RotatedAt.Equal(day2) {
		t.Errorf("dates are created %v, rotated %v", v.CreatedAt, v.RotatedAt)
	}
	if v.Service != "paystack" || v.DashboardURL == "" {
		t.Error("replacing a value lost its service or link")
	}
	if !p.Environments[Development]["EMPTY"].RotatedAt.IsZero() {
		t.Error("a new variable should have no rotated date")
	}
	if !p.Unset(Production, "PAYSTACK_KEY") || p.Unset(Production, "PAYSTACK_KEY") {
		t.Error("Unset should report whether the variable was there")
	}
}

func TestServicesAndDeployments(t *testing.T) {
	p := sample(t)
	p.AddService("Paystack")
	if !slices.Equal(p.Services, []string{"paystack"}) || !p.HasService("PAYSTACK") || p.HasService("clerk") {
		t.Errorf("services = %q", p.Services)
	}
	p.SetDeployment(Deployment{"Vercel", "https://demo-shop.example", "paused"})
	p.SetDeployment(Deployment{"vercel", "https://staging.example", ""})
	if len(p.Deployments) != 2 || p.Deployments[0].Status != "paused" || !p.HasPlatform("VERCEL") {
		t.Errorf("deployments = %+v", p.Deployments)
	}
}

func TestDiffListsNamesOnly(t *testing.T) {
	before, after := sample(t), sample(t)
	after.Set(Production, "PAYSTACK_KEY", Variable{Value: secret.New("FAKE_new")}, day2)
	after.Set(Preview, "NEW", Variable{Value: secret.New("FAKE_x")}, day2)
	after.Unset(Development, "EMPTY")
	after.Notes = ""

	got := Diff(before, after)
	want := ProjectChange{Name: "demo-shop", Kind: Updated, Details: true, Variables: []VariableChange{
		{Development, "EMPTY", Removed}, {Preview, "NEW", Added}, {Production, "PAYSTACK_KEY", Updated},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
	if k := Diff(nil, after).Kind; k != Added {
		t.Errorf("new project: %s", k)
	}
	if k := Diff(before, nil).Kind; k != Removed {
		t.Errorf("deleted project: %s", k)
	}
}

func TestLabelsLinksAndIDs(t *testing.T) {
	for _, bad := range []string{"", " x", "a\nb", "\x1b]0;x\a", strings.Repeat("a", 101), "\xff"} {
		if CheckLabel(bad) == nil {
			t.Errorf("label %q was accepted", bad)
		}
	}
	for _, bad := range []string{"", "example.com", "ftp://x", "https://", "https://u:p@example.com", "javascript:alert(1)"} {
		if CheckURL(bad) == nil {
			t.Errorf("link %q was accepted", bad)
		}
	}
	if a, b := NewID(), NewID(); a == b || !ValidID(a) || ValidID("../"+a[3:]) || ValidID(strings.ToUpper("a"+a[1:])) {
		t.Error("IDs are wrong")
	}
	if _, err := ParseEnvironment("prod"); err == nil {
		t.Error("an unknown environment was accepted")
	}
}
