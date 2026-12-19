package main

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"testing"
)

type fakeSource struct {
	chainID   uint64
	blocks    []ChainBlock
	safeDepth uint64
	finDepth  uint64
	noTags    bool
	errNext   int
	rng       *rand.Rand
	version   int
}

func newFakeSource(chainID uint64, initial int, safeDepth, finDepth uint64, rng *rand.Rand) *fakeSource {
	fs := &fakeSource{
		chainID:   chainID,
		safeDepth: safeDepth,
		finDepth:  finDepth,
		rng:       rng,
	}
	fs.extend(initial)
	return fs
}

func (f *fakeSource) extend(k int) {
	prev := hexZero()
	start := uint64(1)
	if len(f.blocks) > 0 {
		last := f.blocks[len(f.blocks)-1]
		prev = last.Hash
		start = last.Number + 1
	}
	for i := 0; i < k; i++ {
		num := start + uint64(i)
		h := makeBlockHash(num, prev)
		if f.version > 0 {
			h = makeBlockHash(num, fmt.Sprintf("%s_v%d", prev, f.version))
		}
		f.blocks = append(f.blocks, ChainBlock{
			Number:     num,
			Hash:       h,
			ParentHash: prev,
			Logs: []EventLog{
				{TxHash: fmt.Sprintf("tx_%d_%d", num, f.version), LogIndex: 0, Address: "0xabc", Payload: "p"},
			},
		})
		prev = h
	}
}

func (f *fakeSource) maxReorgDepth() uint64 {
	if uint64(len(f.blocks)) <= 1 || f.finDepth <= 1 {
		return 0
	}
	return min(uint64(len(f.blocks))-1, f.finDepth-1)
}

func (f *fakeSource) reorg(depth uint64, newLen int) {
	if depth == 0 || depth >= uint64(len(f.blocks)) {
		return
	}
	f.version++
	f.blocks = f.blocks[:len(f.blocks)-int(depth)]
	f.extend(newLen)
}

func (f *fakeSource) ChainID() uint64 { return f.chainID }

func (f *fakeSource) Head() (uint64, error) {
	if f.errNext > 0 {
		f.errNext--
		return 0, ErrNetwork
	}
	if len(f.blocks) == 0 {
		return 0, nil
	}
	return f.blocks[len(f.blocks)-1].Number, nil
}

func (f *fakeSource) Heads() (uint64, uint64, bool, error) {
	if f.errNext > 0 {
		f.errNext--
		return 0, 0, false, ErrNetwork
	}
	if f.noTags || len(f.blocks) == 0 {
		return 0, 0, false, nil
	}
	head := f.blocks[len(f.blocks)-1].Number
	var safe, fin uint64
	if head > f.safeDepth {
		safe = head - f.safeDepth
	}
	if head > f.finDepth {
		fin = head - f.finDepth
	}
	return safe, fin, true, nil
}

func (f *fakeSource) BlockByNumber(num uint64) (ChainBlock, bool, error) {
	if f.errNext > 0 {
		f.errNext--
		return ChainBlock{}, false, ErrNetwork
	}
	if num == 0 || num > uint64(len(f.blocks)) {
		return ChainBlock{}, false, nil
	}
	return f.blocks[num-1], true, nil
}

func hexZero() string {
	return "0000000000000000000000000000000000000000000000000000000000000000"
}

// Property-based convergence check across 10,000 random network trajectories.
func TestPropertyConvergence10000(t *testing.T) {
	const trajectories = 10000
	master := rand.New(rand.NewPCG(42, 2026))
	for tr := 0; tr < trajectories; tr++ {
		finDepth := uint64(3 + master.IntN(10))
		safeDepth := uint64(1 + master.IntN(int(finDepth)))
		initial := 1 + master.IntN(40)
		src := newFakeSource(1, initial, safeDepth, finDepth, master)
		src.noTags = master.IntN(5) == 0
		store := NewMemoryStore(1)
		sy := NewSyncer(1, src, store)

		actions := 10 + master.IntN(25)
		for a := 0; a < actions; a++ {
			switch master.IntN(4) {
			case 0:
				src.extend(1 + master.IntN(4))
			case 1:
				if md := src.maxReorgDepth(); md > 0 {
					d := uint64(1 + master.IntN(int(min(md, 10))))
					src.reorg(d, int(d)+master.IntN(4))
				}
			case 2:
				src.errNext = 1 + master.IntN(2)
			case 3:
				for s := 0; s < 5; s++ {
					err := sy.Step()
					if err != nil && !errors.Is(err, ErrNetwork) {
						t.Fatalf("traj %d unexpected err: %v", tr, err)
					}
				}
			}
			if err := store.CheckInvariants(); err != nil {
				t.Fatalf("traj %d invariant failed: %v", tr, err)
			}
		}
		// Stabilize network and verify full mirror convergence.
		src.errNext = 0
		for i := 0; i < 200; i++ {
			if err := sy.Step(); err != nil {
				t.Fatalf("traj %d settle err: %v", tr, err)
			}
			if len(store.blocks) == len(src.blocks) &&
				(len(src.blocks) == 0 || store.blocks[len(store.blocks)-1].Hash == src.blocks[len(src.blocks)-1].Hash) {
				break
			}
		}
		if len(store.blocks) != len(src.blocks) {
			t.Fatalf("traj %d length mismatch: got %d want %d", tr, len(store.blocks), len(src.blocks))
		}
		for i := range src.blocks {
			if store.blocks[i].Hash != src.blocks[i].Hash {
				t.Fatalf("traj %d hash mismatch at height %d", tr, i+1)
			}
		}
	}
}

func TestSyncerScenarios(t *testing.T) {
	t.Run("FollowsCanonicalChain", func(t *testing.T) {
		src := newFakeSource(1, 5, 1, 3, rand.New(rand.NewPCG(1, 1)))
		st := NewMemoryStore(1)
		sy := NewSyncer(1, src, st)
		for i := 0; i < 10; i++ {
			if err := sy.Step(); err != nil {
				t.Fatal(err)
			}
		}
		if len(st.blocks) != 5 {
			t.Fatalf("got %d blocks, want 5", len(st.blocks))
		}
	})
	t.Run("RollsBackToCommonAncestor", func(t *testing.T) {
		src := newFakeSource(1, 10, 1, 6, rand.New(rand.NewPCG(2, 2)))
		st := NewMemoryStore(1)
		sy := NewSyncer(1, src, st)
		for i := 0; i < 12; i++ {
			_ = sy.Step()
		}
		src.reorg(2, 4)
		for i := 0; i < 10; i++ {
			if err := sy.Step(); err != nil {
				t.Fatal(err)
			}
		}
		if len(st.journal) == 0 {
			t.Fatal("expected rollback journal entry")
		}
	})
	t.Run("IgnoresLaggingReplica", func(t *testing.T) {
		src := newFakeSource(1, 8, 1, 5, rand.New(rand.NewPCG(3, 3)))
		st := NewMemoryStore(1)
		sy := NewSyncer(1, src, st)
		for i := 0; i < 10; i++ {
			_ = sy.Step()
		}
		saved := append([]ChainBlock(nil), src.blocks...)
		src.blocks = src.blocks[:5] // simulate stale replica
		if err := sy.Step(); err != nil {
			t.Fatal(err)
		}
		if len(st.blocks) != 8 {
			t.Fatalf("lagging replica truncated store: %d", len(st.blocks))
		}
		src.blocks = saved
	})
	t.Run("DetectsChainIDMismatch", func(t *testing.T) {
		src := newFakeSource(99, 3, 1, 2, rand.New(rand.NewPCG(4, 4)))
		sy := NewSyncer(1, src, NewMemoryStore(1))
		if err := sy.Step(); !errors.Is(err, ErrChainIDMismatch) {
			t.Fatalf("got %v want ErrChainIDMismatch", err)
		}
	})
	t.Run("HaltsOnFinalityViolation", func(t *testing.T) {
		src := newFakeSource(1, 10, 1, 3, rand.New(rand.NewPCG(5, 5)))
		st := NewMemoryStore(1)
		sy := NewSyncer(1, src, st)
		for i := 0; i < 12; i++ {
			_ = sy.Step()
		}
		// Corrupt already finalized block
		src.blocks[2].Hash = "deadbeef"
		if err := sy.Step(); !errors.Is(err, ErrFinalityViolation) {
			t.Fatalf("got %v want ErrFinalityViolation", err)
		}
	})
	t.Run("NetworkErrorsRetryable", func(t *testing.T) {
		src := newFakeSource(1, 4, 1, 3, rand.New(rand.NewPCG(6, 6)))
		src.errNext = 1
		sy := NewSyncer(1, src, NewMemoryStore(1))
		if err := sy.Step(); !errors.Is(err, ErrNetwork) {
			t.Fatalf("got %v want ErrNetwork", err)
		}
	})
	t.Run("NoFinalityTagsMode", func(t *testing.T) {
		src := newFakeSource(1, 5, 1, 3, rand.New(rand.NewPCG(7, 7)))
		src.noTags = true
		st := NewMemoryStore(1)
		sy := NewSyncer(1, src, st)
		for i := 0; i < 6; i++ {
			_ = sy.Step()
		}
		if st.finNum != 0 {
			t.Fatalf("expected finNum=0 without tags, got %d", st.finNum)
		}
	})
}

func TestStoreContract(t *testing.T) {
	t.Run("AppendRequiresLink", func(t *testing.T) {
		st := NewMemoryStore(1)
		b1 := ChainBlock{Number: 1, Hash: makeBlockHash(1, hexZero()), ParentHash: hexZero()}
		if err := st.Append(b1); err != nil {
			t.Fatal(err)
		}
		bad := ChainBlock{Number: 2, Hash: "bad", ParentHash: "wrong"}
		if err := st.Append(bad); !errors.Is(err, ErrLinkBroken) {
			t.Fatalf("got %v want ErrLinkBroken", err)
		}
	})
	t.Run("RejectsInvalidLog", func(t *testing.T) {
		st := NewMemoryStore(1)
		b := ChainBlock{Number: 1, Hash: "h1", ParentHash: hexZero(), Logs: []EventLog{{TxHash: ""}}}
		if err := st.Append(b); !errors.Is(err, ErrInvalidLog) {
			t.Fatalf("got %v want ErrInvalidLog", err)
		}
	})
	t.Run("IdempotentUpsert", func(t *testing.T) {
		st := NewMemoryStore(1)
		l := EventLog{TxHash: "tx1", LogIndex: 0, Address: "0x1", Payload: "v"}
		b := ChainBlock{Number: 1, Hash: "h1", ParentHash: hexZero(), Logs: []EventLog{l, l}}
		if err := st.Append(b); err != nil {
			t.Fatal(err)
		}
		if len(st.logs) != 1 {
			t.Fatalf("expected 1 unique log, got %d", len(st.logs))
		}
	})
	t.Run("RollbackProtectsFinalized", func(t *testing.T) {
		st := NewMemoryStore(1)
		b1 := ChainBlock{Number: 1, Hash: "h1", ParentHash: hexZero()}
		_ = st.Append(b1)
		st.MarkFinality(1, 1)
		if err := st.RollbackTo(0); !errors.Is(err, ErrFinalityViolation) {
			t.Fatalf("got %v want ErrFinalityViolation", err)
		}
	})
	t.Run("RollbackMovesSafeAndLogsJournal", func(t *testing.T) {
		st := NewMemoryStore(1)
		prev := hexZero()
		for i := uint64(1); i <= 5; i++ {
			h := makeBlockHash(i, prev)
			_ = st.Append(ChainBlock{Number: i, Hash: h, ParentHash: prev})
			prev = h
		}
		st.MarkFinality(4, 2)
		if err := st.RollbackTo(3); err != nil {
			t.Fatal(err)
		}
		if st.safeNum != 3 || len(st.journal) != 1 || st.journal[0].Removed != 2 {
			t.Fatalf("unexpected rollback state: safe=%d journal=%+v", st.safeNum, st.journal)
		}
	})
}

func TestRetryBackoffBounded(t *testing.T) {
	if got := retryBackoff(0, 100, 1000); got != 100 {
		t.Fatalf("got %d want 100", got)
	}
	if got := retryBackoff(10, 100, 1000); got != 1000 {
		t.Fatalf("got %d want 1000", got)
	}
}
