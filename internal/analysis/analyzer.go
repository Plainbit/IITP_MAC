package analysis

import "github.com/plonxyz/triagectl/internal/models"

// Analyzer inspects artifacts and enriches them with tags
type Analyzer interface {
	Name() string
	Analyze(artifacts []models.Artifact) []models.Artifact
}

// registry of all analyzers
var analyzers []Analyzer

func init() {
	analyzers = []Analyzer{
		&SuspiciousProcessAnalyzer{},
		&NetworkAnomalyAnalyzer{},
		&PersistenceAnomalyAnalyzer{},
		&AntiForensicAnalyzer{},
	}
}

// RegisterAnalyzer adds an analyzer to the pipeline (used for IOC matcher)
func RegisterAnalyzer(a Analyzer) {
	analyzers = append(analyzers, a)
}

// OnProgress, when set by report_cmd.go/app.go, is called with a short
// human-readable message at each analyzer's start and, for AntiForensicAnalyzer
// specifically, periodically during its per-artifact scan -- mirrors
// parsers.OnParserStart, so a slow analyzer (AntiForensicAnalyzer's Pass 1
// walks every artifact, and fs_event alone can be millions of rows) shows up
// as progress instead of a silent black box.
var OnProgress func(message string)

// RunAll runs all registered analyzers on the artifacts
func RunAll(artifacts []models.Artifact) []models.Artifact {
	for _, a := range analyzers {
		if OnProgress != nil {
			OnProgress(a.Name())
		}
		artifacts = a.Analyze(artifacts)
	}
	return artifacts
}
