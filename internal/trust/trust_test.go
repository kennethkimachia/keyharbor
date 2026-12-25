package trust

import (
	"errors"
	"testing"
	"time"

	"github.com/kennethkimachia/keyharbor/internal/crypt"
)

func newKey(t *testing.T, role Role, name string) Key {
	t.Helper()
	id, err := crypt.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return Key{Role: role, Name: name, Recipient: id.Recipient().String()}
}

func TestCompare(t *testing.T) {
	laptop, recovery, stranger := newKey(t, Device, "laptop"), newKey(t, Recovery, "recovery"), newKey(t, Device, "laptop")
	pinned := []Key{laptop, recovery}

	redated := laptop
	redated.AddedAt = time.Now()
	if c := Compare(pinned, []Key{recovery, redated}); !c.Empty() {
		t.Error("order and dates should not count as a change")
	}

	c := Compare(pinned, []Key{laptop, recovery, stranger})
	if len(c.Added) != 1 || c.Added[0].Recipient != stranger.Recipient || len(c.Removed) != 0 {
		t.Error("an extra key with a familiar name was not reported as added")
	}

	swapped := Compare(pinned, []Key{stranger, recovery})
	if len(swapped.Added) != 1 || len(swapped.Removed) != 1 {
		t.Error("a swapped key should be reported as removed and added")
	}

	promoted := recovery
	promoted.Role = Device
	if Compare(pinned, []Key{laptop, promoted}).Empty() {
		t.Error("a changed role was not reported")
	}
}

func TestValidate(t *testing.T) {
	laptop, desktop, recovery := newKey(t, Device, "laptop"), newKey(t, Device, "desktop"), newKey(t, Recovery, "recovery")
	broken := laptop
	broken.Recipient = "age1notakey"
	odd := desktop
	odd.Role = "admin"

	if err := Validate([]Key{laptop, desktop, recovery}); err != nil {
		t.Errorf("a good list was refused: %v", err)
	}
	for name, keys := range map[string][]Key{
		"empty":            nil,
		"no recovery":      {laptop},
		"no device":        {recovery},
		"two recoveries":   {laptop, recovery, newKey(t, Recovery, "other")},
		"repeated key":     {laptop, laptop, recovery},
		"malformed key":    {broken, recovery},
		"unknown role":     {laptop, odd, recovery},
		"key with no name": {newKey(t, Device, ""), recovery},
	} {
		if err := Validate(keys); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: got %v, want ErrInvalid", name, err)
		}
		if _, err := Recipients(keys); err == nil {
			t.Errorf("%s: Recipients accepted it", name)
		}
	}
}
