package exitplan

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

var (
	ErrStatusMissing    = errors.New("exit status report is missing")
	ErrStatusStale      = errors.New("exit status report is stale")
	ErrInventoryMissing = errors.New("exit inventory is missing")
)

const (
	planFileName      = "plan.json"
	statusFileName    = "status.json"
	inventoryFileName = "inventory.json"
)

// WritePlan validates plan and atomically writes <dir>/plan.json using a
// temporary file in the same directory, fsync, chmod 0644 and rename.
func WritePlan(dir string, plan Plan) error {
	if err := ValidatePlan(plan); err != nil {
		return fmt.Errorf("validate plan: %w", err)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create exits directory: %w", err)
	}
	if plan.Exits == nil {
		plan.Exits = []ExitSpec{}
	}
	payload, err := json.MarshalIndent(plan, "", "  ")
	if err != nil {
		return fmt.Errorf("encode plan: %w", err)
	}
	payload = append(payload, '\n')

	tmp, err := os.CreateTemp(dir, "plan.*.tmp")
	if err != nil {
		return fmt.Errorf("create temp plan: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp plan: %w", err)
	}
	if _, err := tmp.Write(payload); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp plan: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp plan: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp plan: %w", err)
	}
	if err := os.Rename(tmpName, filepath.Join(dir, planFileName)); err != nil {
		return fmt.Errorf("rename plan: %w", err)
	}
	cleanup = false
	if dirFile, err := os.Open(dir); err == nil {
		_ = dirFile.Sync()
		_ = dirFile.Close()
	}
	return nil
}

// ReadStatus reads <dir>/status.json, rejects stale files older than maxAge
// (when maxAge > 0) and validates the payload.
func ReadStatus(dir string, maxAge time.Duration) (StatusReport, error) {
	path := filepath.Join(dir, statusFileName)
	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return StatusReport{}, fmt.Errorf("%w: %s", ErrStatusMissing, path)
		}
		return StatusReport{}, fmt.Errorf("stat status report: %w", err)
	}
	if maxAge > 0 && time.Since(info.ModTime()) > maxAge {
		return StatusReport{}, fmt.Errorf("%w: age %s exceeds %s", ErrStatusStale, time.Since(info.ModTime()), maxAge)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return StatusReport{}, fmt.Errorf("read status report: %w", err)
	}
	var report StatusReport
	if err := json.Unmarshal(data, &report); err != nil {
		return StatusReport{}, fmt.Errorf("decode status report: %w", err)
	}
	if err := ValidateStatusReport(report); err != nil {
		return StatusReport{}, fmt.Errorf("invalid status report: %w", err)
	}
	return report, nil
}

// ReadInventory reads and validates <dir>/inventory.json.
func ReadInventory(dir string) (Inventory, error) {
	path := filepath.Join(dir, inventoryFileName)
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Inventory{}, fmt.Errorf("%w: %s", ErrInventoryMissing, path)
		}
		return Inventory{}, fmt.Errorf("read inventory: %w", err)
	}
	var inventory Inventory
	if err := json.Unmarshal(data, &inventory); err != nil {
		return Inventory{}, fmt.Errorf("decode inventory: %w", err)
	}
	if err := ValidateInventory(inventory); err != nil {
		return Inventory{}, fmt.Errorf("invalid inventory: %w", err)
	}
	if inventory.HostInterfaces == nil {
		inventory.HostInterfaces = []string{}
	}
	return inventory, nil
}
