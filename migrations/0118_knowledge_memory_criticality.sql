ALTER TABLE knowledge_memory ADD COLUMN criticality TEXT NOT NULL DEFAULT 'medium'
    CHECK (criticality IN ('critical', 'high', 'medium', 'low'));
ALTER TABLE knowledge_memory ADD COLUMN published_at INTEGER;
ALTER TABLE knowledge_memory ADD COLUMN meaningful_revision INTEGER NOT NULL DEFAULT 0
    CHECK (meaningful_revision BETWEEN 0 AND 9007199254740991);
ALTER TABLE knowledge_memory ADD COLUMN meaningful_at INTEGER;
ALTER TABLE knowledge_memory ADD COLUMN new_for INTEGER CHECK (new_for BETWEEN 1 AND 86400);
ALTER TABLE knowledge_memory ADD COLUMN new_until INTEGER;
ALTER TABLE knowledge_memory ADD COLUMN origin_session TEXT;
ALTER TABLE knowledge_memory ADD COLUMN revision_session TEXT;
ALTER TABLE knowledge_memory ADD COLUMN last_change_session TEXT;
ALTER TABLE knowledge_memory ADD COLUMN review_session TEXT;

UPDATE knowledge_memory
SET published_at = COALESCE(reviewed_at, created_at),
    meaningful_at = COALESCE(reviewed_at, created_at), meaningful_revision = 1
WHERE disposition = 'published';

ALTER TABLE knowledge_memory_lifecycle ADD COLUMN criticality TEXT NOT NULL DEFAULT 'medium'
    CHECK (criticality IN ('critical', 'high', 'medium', 'low'));
ALTER TABLE knowledge_memory_lifecycle ADD COLUMN origin_session TEXT;
ALTER TABLE knowledge_memory_lifecycle ADD COLUMN meaningful_revision INTEGER;
