package controller

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/cybertanky-ya/hydrat/internal/exitplan"
	"github.com/cybertanky-ya/hydrat/internal/store"
)

// ExitPlanWriter synchronises the controller exits registry with the host
// script contract: data/exits/plan.json is rewritten atomically whenever the
// registry content changes. Disabled exits stay in the plan so the host
// script can remove their routing rules instead of orphaning them.
type ExitPlanWriter struct {
	// Dir is the exits directory containing plan.json (cfg.Exits.Dir).
	Dir string
	// ListExits reads the registry. Nil falls back to no exits.
	ListExits func(context.Context) ([]store.Exit, error)

	mu           sync.Mutex
	generation   int
	generationOK bool
	lastDigest   string
}

// BuildPlan maps registry rows to the host script plan payload. Generation is
// left zero; ExitPlanWriter assigns it on write.
func BuildPlan(exits []store.Exit) exitplan.Plan {
	specs := make([]exitplan.ExitSpec, 0, len(exits))
	for _, exit := range exits {
		specs = append(specs, exitplan.ExitSpec{
			ID:                  exit.ID,
			Name:                exit.Name,
			Kind:                exit.Kind,
			HostIface:           exit.HostIface,
			Enabled:             exit.Enabled,
			HandshakeTimeoutSec: exit.HandshakeTimeoutSec,
		})
	}
	return exitplan.Plan{Exits: specs}
}

// Sync writes plan.json when the registry content changed since the previous
// sync. It reports whether a write happened. The first sync adopts the
// generation of an existing plan.json and increments it on the first change.
func (writer *ExitPlanWriter) Sync(ctx context.Context) (bool, error) {
	if writer.Dir == "" {
		return false, errors.New("exit plan writer requires a directory")
	}
	var exits []store.Exit
	if writer.ListExits != nil {
		var err error
		exits, err = writer.ListExits(ctx)
		if err != nil {
			return false, fmt.Errorf("list exits: %w", err)
		}
	}
	plan := BuildPlan(exits)
	digest, err := planContentDigest(plan)
	if err != nil {
		return false, err
	}
	writer.mu.Lock()
	defer writer.mu.Unlock()
	if writer.generationOK && writer.lastDigest == digest {
		return false, nil
	}
	if !writer.generationOK {
		generation, err := readPlanGeneration(filepath.Join(writer.Dir, "plan.json"))
		if err != nil {
			return false, err
		}
		writer.generation = generation
		writer.generationOK = true
	}
	if writer.lastDigest != digest {
		writer.generation++
	}
	plan.Generation = writer.generation
	if err := exitplan.WritePlan(writer.Dir, plan); err != nil {
		return false, err
	}
	writer.lastDigest = digest
	return true, nil
}

func planContentDigest(plan exitplan.Plan) (string, error) {
	payload, err := json.Marshal(plan.Exits)
	if err != nil {
		return "", fmt.Errorf("encode plan content: %w", err)
	}
	digest := sha256.Sum256(payload)
	return hex.EncodeToString(digest[:]), nil
}

func readPlanGeneration(path string) (int, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, fmt.Errorf("read existing exit plan: %w", err)
	}
	var existing exitplan.Plan
	if err := json.Unmarshal(data, &existing); err != nil {
		return 0, fmt.Errorf("decode existing exit plan: %w", err)
	}
	if existing.Generation < 0 {
		return 0, fmt.Errorf("existing exit plan generation %d is negative", existing.Generation)
	}
	return existing.Generation, nil
}
