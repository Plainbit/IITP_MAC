package collectors

import (
	"context"
	"github.com/plonxyz/triagectl/internal/models"
)

// Collector interface that all artifact collectors must implement
type Collector interface {
	ID() string
	Name() string
	Description() string
	RequiresRoot() bool
	Collect(ctx context.Context) ([]models.Artifact, error)
}

// Registry holds all available collectors
var Registry = []Collector{
	// JSON-driven: runs commands from configs/live_commands.json
	&CommandCollector{},

	// JSON-driven: copies files from configs/collection_targets.json
	&FileTargetsCollector{},

	// Unified log archive (portable .logarchive via log collect)
	&UnifiedLogsCollector{},
}
