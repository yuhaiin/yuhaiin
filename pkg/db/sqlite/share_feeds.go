package sqlite

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net"
	"net/url"
	"uuid"

	contractsubscription "github.com/Asutorufa/yuhaiin/pkg/contract/subscription"
	"github.com/Asutorufa/yuhaiin/pkg/log"
)

// shareFeedsMigration replaces publishes with share feeds. A share feed is
// identified by an ID so it can be renamed, and served by a random token.
// Fetch statistics are runtime data kept apart from the configuration row.
var shareFeedsMigration = Migration{Version: 28, Name: "share_feeds", Transform: migrateShareFeeds}

func migrateShareFeeds(ctx context.Context, tx *sql.Tx) error {
	for _, statement := range []string{
		`CREATE TABLE share_feeds (
			id          TEXT PRIMARY KEY,
			updated_at  INTEGER NOT NULL,
			data_json   TEXT NOT NULL CHECK (json_valid(data_json))
		)`,
		`CREATE TABLE share_feed_access (
			id            TEXT PRIMARY KEY,
			last_access   INTEGER NOT NULL DEFAULT 0,
			access_count  INTEGER NOT NULL DEFAULT 0
		)`,
	} {
		if _, err := tx.ExecContext(ctx, statement); err != nil {
			return err
		}
	}
	type row struct {
		name, data string
		updatedAt  int64
	}
	rows, err := tx.QueryContext(ctx, `SELECT name, updated_at, data_json FROM publishes ORDER BY name`)
	if err != nil {
		return fmt.Errorf("read publishes: %w", err)
	}
	var legacy []row
	for rows.Next() {
		var item row
		if err := rows.Scan(&item.name, &item.updatedAt, &item.data); err != nil {
			_ = rows.Close()
			return err
		}
		legacy = append(legacy, item)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, item := range legacy {
		id, document, err := legacyPublishShareFeed(item.name, item.data, item.updatedAt)
		if err != nil {
			log.Warn("drop invalid publish while migrating to share feeds", "name", item.name, "err", err)
			continue
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO share_feeds(id, updated_at, data_json) VALUES (?, ?, ?)`, id, item.updatedAt, document); err != nil {
			return fmt.Errorf("migrate publish %q: %w", item.name, err)
		}
	}
	_, err = tx.ExecContext(ctx, `DROP TABLE publishes`)
	return err
}

// legacyPublish is the document stored by the publish feature that share
// feeds replaced.
type legacyPublish struct {
	Name     string   `json:"name"`
	Points   []string `json:"points"`
	Address  string   `json:"address"`
	Insecure bool     `json:"insecure"`
}

// legacyPublishShareFeed converts a stored publish into a share feed document.
// The old path and password are dropped: the feed gets a new token.
func legacyPublishShareFeed(name, data string, updatedAt int64) (id string, document string, err error) {
	var publish legacyPublish
	if err := json.Unmarshal([]byte(data), &publish); err != nil {
		return "", "", errors.New("invalid publish configuration")
	}
	if publish.Name == "" {
		publish.Name = name
	}
	if publish.Name == "" {
		return "", "", errors.New("publish configuration has no name")
	}
	feed := contractsubscription.ShareFeed{
		ID:        uuid.New().String(),
		Name:      publish.Name,
		Enabled:   true,
		Token:     newShareFeedToken(),
		BaseURL:   legacyPublishBaseURL(publish.Address, publish.Insecure),
		Entries:   []contractsubscription.ShareFeedEntry{},
		CreatedAt: updatedAt,
		UpdatedAt: updatedAt,
	}
	seen := map[string]bool{}
	for _, point := range publish.Points {
		if point == "" || seen[point] {
			continue
		}
		seen[point] = true
		feed.Entries = append(feed.Entries, contractsubscription.ShareFeedEntry{Kind: contractsubscription.ShareFeedEntryNode, Value: point})
	}
	encoded, err := json.Marshal(feed)
	if err != nil {
		return "", "", err
	}
	return feed.ID, string(encoded), nil
}

func legacyPublishBaseURL(address string, insecure bool) string {
	if address == "" {
		return ""
	}
	scheme := "https"
	if insecure {
		scheme = "http"
	}
	if _, _, err := net.SplitHostPort(address); err != nil {
		// A bare host keeps the scheme's default port.
		if net.ParseIP(address) != nil && net.ParseIP(address).To4() == nil {
			address = "[" + address + "]"
		}
	}
	u, err := url.Parse(scheme + "://" + address)
	if err != nil || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return ""
	}
	return u.String()
}

func newShareFeedToken() string {
	token := make([]byte, 32)
	_, _ = rand.Read(token)
	return base64.RawURLEncoding.EncodeToString(token)
}
