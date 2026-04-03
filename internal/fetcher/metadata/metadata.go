package metadata

import (
	"context"
	"loupe/internal/vulndb"
)

type MetaStore struct {
	db *vulndb.DB
}

func NewMetaStore(db *vulndb.DB) *MetaStore {
	return &MetaStore{db: db}
}

func (m *MetaStore) GetSourceMeta(ctx context.Context, vulnSrouce string, feedName string) (*vulndb.SourceMetaVersion, error) {
	return m.db.GetSourceMeta(ctx, vulnSrouce, feedName)
}

func (m *MetaStore) UpsertSourceMeta(ctx context.Context, meta *vulndb.SourceMetaVersion) error {
	return m.db.UpsertSourceMeta(ctx, meta)
}
