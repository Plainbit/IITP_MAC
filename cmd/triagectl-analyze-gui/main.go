package main

import (
	"embed"
	"io/fs"
	"log"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/mac"
)

//go:embed all:frontend
var assetsFS embed.FS

func main() {
	frontendFS, err := fs.Sub(assetsFS, "frontend")
	if err != nil {
		log.Fatal(err)
	}

	app := NewApp()

	err = wails.Run(&options.App{
		Title:  "IITP_MAC — 분석기",
		Width:  980,
		Height: 680,
		AssetServer: &assetserver.Options{
			Assets: frontendFS,
			// Everything the frontend does not have is tried against the
			// finished collection, which is how report.html reaches the
			// webview at all -- it lives beside the evidence, not in the
			// embedded assets.
			Handler: app.reports,
		},
		BackgroundColour: &options.RGBA{R: 13, G: 13, B: 13, A: 255},
		OnStartup:        app.startup,
		Bind:             []interface{}{app},
		Mac: &mac.Options{
			TitleBar: mac.TitleBarHiddenInset(),
		},
	})
	if err != nil {
		log.Fatal(err)
	}
}
