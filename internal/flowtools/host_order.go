package flowtools

import (
	"context"
	"errors"
	"fmt"
	"net/http"
)

type hostPosition struct {
	UUID         string `json:"uuid"`
	ViewPosition int    `json:"viewPosition"`
}

// Remnawave accepts viewPosition only on /hosts/actions/reorder. Never
// renumber the entire subscription or use a mutable remark to identify a row.
func (c *remnawaveClient) restorePublicHostOrder(ctx context.Context, before []remnaHostSummary, entries []pushedEntry, previous map[string]string, route int, inject bool) error {
	owned := make(map[string]bool, len(previous))
	for _, id := range previous {
		owned[id] = true
	}
	positions := make(map[string]hostPosition)
	var first *hostPosition
	for _, h := range before {
		if h.UUID == "" || h.IsHidden || h.IsDisabled || h.ViewPosition == nil {
			continue
		}
		p := hostPosition{h.UUID, *h.ViewPosition}
		positions[h.UUID] = p
		// During recovery a new carrier can replace a recorded duplicate.
		// Keep the first visible slot belonging to this Flow's route.
		if inject && owned[h.UUID] && h.VlessRouteID != nil && *h.VlessRouteID == route &&
			(first == nil || p.ViewPosition < first.ViewPosition) {
			first = &p
		}
	}
	var current []remnaHostSummary
	var changes []hostPosition
	for _, entry := range entries {
		id := entry.HostUUID
		if id == "" {
			continue
		}
		want, known := positions[id]
		if first != nil && (!known || first.ViewPosition < want.ViewPosition) {
			want, known = *first, true
		}
		if !known {
			continue // New host with no previous position.
		}
		if current == nil {
			var err error
			current, err = c.listHosts(ctx)
			if err != nil {
				return err
			}
		}
		var actual *int
		var occupied string
		for _, h := range current {
			if h.UUID == id && !h.IsHidden && !h.IsDisabled {
				actual = h.ViewPosition
			}
			if h.UUID != id && h.ViewPosition != nil && *h.ViewPosition == want.ViewPosition {
				if h.UUID != want.UUID || h.IsHidden || !h.IsDisabled {
					return fmt.Errorf("позиция %d уже занята другим хостом", want.ViewPosition)
				}
				occupied = h.UUID
			}
		}
		if actual == nil {
			return errors.New("Remnawave не вернул позицию опубликованного хоста")
		}
		if *actual == want.ViewPosition {
			continue
		}
		changes = append(changes, hostPosition{id, want.ViewPosition})
		if occupied != "" {
			// Only the confirmed, retired carrier can be swapped with its replacement.
			changes = append(changes, hostPosition{occupied, *actual})
		}
	}
	if len(changes) == 0 {
		return nil
	}
	return c.reorderHosts(ctx, changes)
}

func (c *remnawaveClient) reorderHosts(ctx context.Context, changes []hostPosition) error {
	var result struct {
		Updated bool `json:"isUpdated"`
	}
	if err := c.call(ctx, http.MethodPost, "/hosts/actions/reorder", map[string]any{"hosts": changes}, &result); err != nil {
		return err
	}
	if !result.Updated {
		return errors.New("Remnawave не подтвердил восстановление порядка хостов")
	}
	after, err := c.listHosts(ctx)
	if err != nil {
		return err
	}
	actual := make(map[string]int, len(after))
	for _, row := range after {
		if row.ViewPosition != nil {
			actual[row.UUID] = *row.ViewPosition
		}
	}
	for _, h := range changes {
		if pos, ok := actual[h.UUID]; !ok || pos != h.ViewPosition {
			return fmt.Errorf("Remnawave не сохранил позицию %d", h.ViewPosition)
		}
	}
	return nil
}
