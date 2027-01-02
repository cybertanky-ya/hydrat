package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/cybertanky-ya/hydrat/internal/exitplan"
)

var ErrExitNotFound = errors.New("exit not found")

// Exit is a host-managed egress interface persisted in the exits table.
// Mark and TableID are derived from ID via exitplan.
type Exit struct {
	ID                  int    `json:"id"`
	Name                string `json:"name"`
	Kind                string `json:"kind"`
	HostIface           string `json:"host_iface"`
	Mark                int    `json:"mark"`
	TableID             int    `json:"table_id"`
	MTU                 *int   `json:"mtu,omitempty"`
	Endpoint            string `json:"endpoint"`
	HandshakeTimeoutSec *int   `json:"handshake_timeout_sec,omitempty"`
	UDPEnabled          bool   `json:"udp_enabled"`
	Weight              int    `json:"weight"`
	Enabled             bool   `json:"enabled"`
	CreatedAt           int64  `json:"created_at"`
	UpdatedAt           int64  `json:"updated_at"`
}

// ExitPatch carries optional field updates for UpdateExit. Nil pointers leave
// the current value unchanged.
type ExitPatch struct {
	Name                *string
	Kind                *string
	HostIface           *string
	MTU                 *int
	Endpoint            *string
	HandshakeTimeoutSec *int
	UDPEnabled          *bool
	Weight              *int
	Enabled             *bool
}

func validateExit(exit Exit) error {
	if !exitplan.ValidExitID(exit.ID) {
		return fmt.Errorf("exit id %d out of range %d..%d", exit.ID, exitplan.MinExitID, exitplan.MaxExitID)
	}
	if strings.TrimSpace(exit.Name) == "" {
		return errors.New("exit name must not be empty")
	}
	if !exitplan.ValidKind(exit.Kind) {
		return fmt.Errorf("exit kind %q is not supported", exit.Kind)
	}
	if !exitplan.ValidHostIface(exit.HostIface) {
		return fmt.Errorf("exit host_iface %q is invalid", exit.HostIface)
	}
	if exit.HandshakeTimeoutSec != nil && *exit.HandshakeTimeoutSec <= 0 {
		return errors.New("exit handshake_timeout_sec must be positive")
	}
	if exit.MTU != nil && (*exit.MTU <= 0 || *exit.MTU > 65535) {
		return errors.New("exit mtu must be between 1 and 65535")
	}
	if exit.Weight <= 0 {
		return errors.New("exit weight must be positive")
	}
	return nil
}

func (exit *Exit) deriveRouting() error {
	mark, err := exitplan.MarkForID(exit.ID)
	if err != nil {
		return err
	}
	table, err := exitplan.TableForID(exit.ID)
	if err != nil {
		return err
	}
	exit.Mark = mark
	exit.TableID = table
	return nil
}

// ListExits returns all exits ordered by id.
func (store *Store) ListExits(ctx context.Context) ([]Exit, error) {
	rows, err := store.db.QueryContext(ctx, `
		SELECT id, name, kind, host_iface, mark, table_id, mtu, endpoint,
		       handshake_timeout_sec, udp_enabled, weight, enabled,
		       created_at, updated_at
		FROM exits
		ORDER BY id
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]Exit, 0)
	for rows.Next() {
		var exit Exit
		if err := rows.Scan(
			&exit.ID, &exit.Name, &exit.Kind, &exit.HostIface,
			&exit.Mark, &exit.TableID, &exit.MTU, &exit.Endpoint,
			&exit.HandshakeTimeoutSec, &exit.UDPEnabled, &exit.Weight,
			&exit.Enabled, &exit.CreatedAt, &exit.UpdatedAt,
		); err != nil {
			return nil, err
		}
		result = append(result, exit)
	}
	return result, rows.Err()
}

// GetExit returns a single exit by id.
func (store *Store) GetExit(ctx context.Context, id int) (Exit, error) {
	var exit Exit
	err := store.db.QueryRowContext(ctx, `
		SELECT id, name, kind, host_iface, mark, table_id, mtu, endpoint,
		       handshake_timeout_sec, udp_enabled, weight, enabled,
		       created_at, updated_at
		FROM exits WHERE id=?
	`, id).Scan(
		&exit.ID, &exit.Name, &exit.Kind, &exit.HostIface,
		&exit.Mark, &exit.TableID, &exit.MTU, &exit.Endpoint,
		&exit.HandshakeTimeoutSec, &exit.UDPEnabled, &exit.Weight,
		&exit.Enabled, &exit.CreatedAt, &exit.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return Exit{}, ErrExitNotFound
	}
	if err != nil {
		return Exit{}, err
	}
	return exit, nil
}

// CreateExit inserts a new exit after deriving mark/table_id and validating
// fields. Weight defaults to 100 when omitted (zero).
func (store *Store) CreateExit(ctx context.Context, exit Exit) error {
	if exit.Weight == 0 {
		exit.Weight = exitplan.DefaultWeight
	}
	if err := exit.deriveRouting(); err != nil {
		return err
	}
	if err := validateExit(exit); err != nil {
		return err
	}
	now := time.Now().Unix()
	_, err := store.db.ExecContext(ctx, `
		INSERT INTO exits(
			id, name, kind, host_iface, mark, table_id, mtu, endpoint,
			handshake_timeout_sec, udp_enabled, weight, enabled,
			created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, exit.ID, exit.Name, exit.Kind, exit.HostIface, exit.Mark, exit.TableID,
		exit.MTU, exit.Endpoint, exit.HandshakeTimeoutSec, exit.UDPEnabled,
		exit.Weight, exit.Enabled, now, now)
	if err != nil {
		return fmt.Errorf("insert exit: %w", err)
	}
	return nil
}

// UpdateExit applies patch to an existing exit and persists it atomically.
func (store *Store) UpdateExit(ctx context.Context, id int, patch ExitPatch) error {
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	var exit Exit
	err = tx.QueryRowContext(ctx, `
		SELECT id, name, kind, host_iface, mark, table_id, mtu, endpoint,
		       handshake_timeout_sec, udp_enabled, weight, enabled,
		       created_at, updated_at
		FROM exits WHERE id=?
	`, id).Scan(
		&exit.ID, &exit.Name, &exit.Kind, &exit.HostIface,
		&exit.Mark, &exit.TableID, &exit.MTU, &exit.Endpoint,
		&exit.HandshakeTimeoutSec, &exit.UDPEnabled, &exit.Weight,
		&exit.Enabled, &exit.CreatedAt, &exit.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrExitNotFound
	}
	if err != nil {
		return err
	}

	if patch.Name != nil {
		exit.Name = *patch.Name
	}
	if patch.Kind != nil {
		exit.Kind = *patch.Kind
	}
	if patch.HostIface != nil {
		exit.HostIface = *patch.HostIface
	}
	if patch.MTU != nil {
		exit.MTU = patch.MTU
	}
	if patch.Endpoint != nil {
		exit.Endpoint = *patch.Endpoint
	}
	if patch.HandshakeTimeoutSec != nil {
		exit.HandshakeTimeoutSec = patch.HandshakeTimeoutSec
	}
	if patch.UDPEnabled != nil {
		exit.UDPEnabled = *patch.UDPEnabled
	}
	if patch.Weight != nil {
		exit.Weight = *patch.Weight
	}
	if patch.Enabled != nil {
		exit.Enabled = *patch.Enabled
	}
	if err := exit.deriveRouting(); err != nil {
		return err
	}
	if err := validateExit(exit); err != nil {
		return err
	}
	exit.UpdatedAt = time.Now().Unix()

	result, err := tx.ExecContext(ctx, `
		UPDATE exits
		SET name=?, kind=?, host_iface=?, mark=?, table_id=?, mtu=?,
		    endpoint=?, handshake_timeout_sec=?, udp_enabled=?, weight=?,
		    enabled=?, updated_at=?
		WHERE id=?
	`, exit.Name, exit.Kind, exit.HostIface, exit.Mark, exit.TableID,
		exit.MTU, exit.Endpoint, exit.HandshakeTimeoutSec, exit.UDPEnabled,
		exit.Weight, exit.Enabled, exit.UpdatedAt, exit.ID)
	if err != nil {
		return fmt.Errorf("update exit: %w", err)
	}
	if err := requireAffected(result, "exit"); err != nil {
		return ErrExitNotFound
	}
	return tx.Commit()
}

// DeleteExit removes an exit by id.
func (store *Store) DeleteExit(ctx context.Context, id int) error {
	result, err := store.db.ExecContext(ctx, `DELETE FROM exits WHERE id=?`, id)
	if err != nil {
		return fmt.Errorf("delete exit: %w", err)
	}
	if err := requireAffected(result, "exit"); err != nil {
		return ErrExitNotFound
	}
	return nil
}

// ListExitIDs returns all allocated exit ids.
func (store *Store) ListExitIDs(ctx context.Context) ([]int, error) {
	rows, err := store.db.QueryContext(ctx, `SELECT id FROM exits ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int
	for rows.Next() {
		var id int
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// AllocateFreeExitID returns the lowest free exit id 1..999.
func (store *Store) AllocateFreeExitID(ctx context.Context) (int, error) {
	used, err := store.ListExitIDs(ctx)
	if err != nil {
		return 0, err
	}
	return exitplan.AllocateExitID(used)
}
