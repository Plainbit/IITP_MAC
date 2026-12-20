// Package gui holds what the collector and analyzer GUIs both need.
//
// It is deliberately small. The two apps were split so the machine under
// examination runs only the collector, and a shared package that grew to
// hold "most of the GUI" would put that back. What lives here is what both
// genuinely do: report an outcome, and ask the user for a directory.
//
// CollectionResult keeps the field names the single app already sent, so
// neither frontend's handling of a result had to change when they split.
package gui

import (
	"context"

	"github.com/wailsapp/wails/v2/pkg/runtime"
)

// CollectionResult is returned to the frontend.
type CollectionResult struct {
	OutputDir string `json:"output_dir"`
	Total     int    `json:"total"`
	Elapsed   string `json:"elapsed"`
	Error     string `json:"error,omitempty"`
}

// SelectDir opens the native directory picker and returns "" if dismissed.
func SelectDir(ctx context.Context, title string) string {
	dir, err := runtime.OpenDirectoryDialog(ctx, runtime.OpenDialogOptions{Title: title})
	if err != nil {
		return ""
	}
	return dir
}
