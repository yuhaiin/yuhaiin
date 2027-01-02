package lru

import (
	"testing"
	"time"

	"github.com/Asutorufa/yuhaiin/pkg/utils/assert"
)

func TestLru(t *testing.T) {
	l := NewSyncLru(WithCapacity[string, string](4))

	l.Add("a", "a")
	l.Add("b", "b")
	l.Add("c", "c")

	c, ok := l.Load("b")
	assert.Equal(t, true, ok)
	assert.Equal(t, "b", c)

	c, ok = l.Load("a")
	assert.Equal(t, true, ok)
	assert.Equal(t, "a", c)

	c, ok = l.Load("c")
	assert.Equal(t, true, ok)
	assert.Equal(t, "c", c)

	l.Add("d", "d")
	l.Add("e", "e")

	_, ok = l.Load("b")
	assert.Equal(t, false, ok)
	for _, key := range []string{"a", "c", "d", "e"} {
		_, ok = l.Load(key)
		assert.Equal(t, true, ok)
	}

	l.Add("a", "updated")
	c, _ = l.Load("a")
	assert.Equal(t, "updated", c)
	assert.Equal(t, 4, l.Len())
}

func TestSyncLruLoadOrAddWithTimeout(t *testing.T) {
	l := NewSyncLru(WithCapacity[string, string](4), WithDefaultTimeout[string, string](time.Hour))
	one := func() string { return "one" }

	// A zero timeout expires at once; it does not mean "forever".
	_, ok := l.LoadOrAddWithTimeout("a", one, 0)
	assert.Equal(t, false, ok)
	time.Sleep(2 * time.Millisecond)

	_, ok = l.LoadOrAddWithTimeout("a", one, time.Minute)
	assert.Equal(t, false, ok)
	v, ok := l.LoadOrAddWithTimeout("a", func() string { return "two" }, time.Minute)
	assert.Equal(t, true, ok)
	assert.Equal(t, "one", v)
}

func TestExpire(t *testing.T) {
	l := NewSyncLru(WithCapacity[string, string](4))

	l.AddWithTimeout("a", "a", time.Second)

	_, ok := l.Load("a")
	assert.Equal(t, true, ok)

	time.Sleep(time.Second * 2)

	_, expired, ok := l.LoadOptimistically("a")
	assert.Equal(t, true, expired)
	assert.Equal(t, true, ok)

	_, ok = l.Load("a")
	assert.Equal(t, false, ok)
}

func BenchmarkNewLru(b *testing.B) {
	l := NewSyncLru[string, string]()

	l.Add("a", "a")
	l.Add("b", "b")
	l.Add("c", "c")

	b.RunParallel(func(p *testing.PB) {
		for p.Next() {
			l.Load("a")
		}
	})
}
