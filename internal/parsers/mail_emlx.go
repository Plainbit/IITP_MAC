package parsers

import (
	"bytes"
	"encoding/base64"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/plonxyz/triagectl/internal/models"
)

// parseMailMessages walks every .emlx file under a collected ~/Library/Mail/V10
// tree (see the mail_messages collection target) and decodes Apple Mail's
// on-disk message format: a decimal byte-count line, followed by exactly that
// many bytes of a standard RFC 822 message, followed by a trailing plist of
// Mail's own bookkeeping metadata. The byte-count-prefix + plist-trailer shape
// is Apple's long-documented, stable .emlx format; only the RFC 822 message
// itself is decoded into headers/body, via Go's standard net/mail and mime
// packages -- a public IETF format, not a reverse-engineered guess. The
// trailer plist's exact keys are NOT hardcoded: unlike the message envelope
// format, no real .emlx sample has been checked to confirm which fields Mail
// actually writes into it on this macOS version, so it is stored generically
// (the whole decoded map) instead of assumed field names.
func parseMailMessages(filesDir, username, hostname string) []models.Artifact {
	var artifacts []models.Artifact
	if username == "" {
		return artifacts
	}
	root := userPath(filesDir, username, "Library", "Mail", "V10")
	manifest := loadFileManifest(filesDir)

	filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".emlx") {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		modTime, _ := fileTimes(manifest, filesDir, path, info)
		artifacts = append(artifacts, parseOneEmlx(filesDir, path, hostname, modTime))
		return nil
	})
	return artifacts
}

func parseOneEmlx(filesDir, path, hostname string, modTime time.Time) models.Artifact {
	data := map[string]interface{}{
		// Where the message lives on the examined Mac, not where its copy
		// sits inside this collection. The two differ by the run folder's
		// name, so storing the copy's path gave every message a location
		// that exists on no machine under examination and changes on every
		// run. SourcePath below keeps the in-collection path, which is what
		// that field is for.
		"path": originalPath(filesDir, path),
		"name": filepath.Base(path),
	}
	// Set from the message's Date header if it has a parsable one; stays nil
	// otherwise, so a message with no usable date reads as 시각 불명 rather
	// than borrowing the file's mtime and looking dated when it isn't.
	var mailDate *time.Time

	raw, err := os.ReadFile(path)
	if err != nil {
		data["error"] = err.Error()
		return mailBodyArtifact(hostname, path, modTime, nil, data)
	}

	nl := bytes.IndexByte(raw, '\n')
	if nl < 0 {
		data["error"] = "no length-prefix line"
		return mailBodyArtifact(hostname, path, modTime, nil, data)
	}
	// The bound is checked by subtraction, never as nl+1+length: strconv.Atoi
	// accepts up to MaxInt64 without error, and computing that sum in int
	// overflows to a negative number, which passes a "> len(raw)" test and
	// then panics on the slice below. nl < len(raw) always (it's an index
	// found by IndexByte), so len(raw)-nl-1 can't underflow. A 21-byte .emlx
	// whose first line is "9223372036854775807" was enough to take down the
	// whole run: parseMailMessages is part of ParseAll, which finishes before
	// the first SQLite write, so a panic here loses every artifact collected.
	length, err := strconv.Atoi(strings.TrimSpace(string(raw[:nl])))
	if err != nil || length < 0 || length > len(raw)-nl-1 {
		data["error"] = "invalid emlx length prefix"
		return mailBodyArtifact(hostname, path, modTime, nil, data)
	}
	msgBytes := raw[nl+1 : nl+1+length]
	trailer := raw[nl+1+length:]

	if m, err := mail.ReadMessage(bytes.NewReader(msgBytes)); err == nil {
		data["from"] = decodeMimeHeader(m.Header.Get("From"))
		data["to"] = decodeMimeHeader(m.Header.Get("To"))
		data["cc"] = decodeMimeHeader(m.Header.Get("Cc"))
		data["subject"] = decodeMimeHeader(m.Header.Get("Subject"))
		data["message_id"] = m.Header.Get("Message-Id")
		if t, err := m.Header.Date(); err == nil {
			// The message's own Date header becomes this artifact's event
			// time. The file's mtime, which was being used, is when Mail
			// last wrote the .emlx locally -- a sync artefact that says
			// nothing about when the mail was sent or received, and on a
			// re-synced mailbox it is the same recent timestamp for every
			// message. Kept below as file_mtime rather than discarded.
			mailDate = &t
			data["date"] = t.Format(time.RFC3339)
		}
		if body, ok := extractBodyText(m.Header.Get("Content-Type"), m.Header.Get("Content-Transfer-Encoding"), m.Body); ok {
			data["body_text"] = body
		} else {
			// Not a failure: non-UTF-8 charsets and undecodable encodings are
			// simply not rendered here -- the untouched original bytes remain
			// fully intact in this same .emlx file on disk regardless.
			data["body_note"] = "본문 텍스트 디코딩 불가 (원본 .emlx 파일은 그대로 보존됨)"
		}
	} else {
		data["error"] = "RFC822 decode failed: " + err.Error()
	}

	if len(bytes.TrimSpace(trailer)) > 0 {
		if v, err := decodePlistBytes(trailer); err == nil {
			if m, ok := v.(map[string]interface{}); ok && len(m) > 0 {
				data["trailer"] = m
			}
		}
	}

	return mailBodyArtifact(hostname, path, modTime, mailDate, data)
}

// mailBodyArtifact builds the artifact. eventTime is the message's own Date
// when it had a parsable one; the file's mtime is recorded separately as
// file_mtime either way, so the local write time stays available without
// standing in for when the mail was sent.
func mailBodyArtifact(hostname, path string, modTime time.Time, eventTime *time.Time, data map[string]interface{}) models.Artifact {
	data["file_mtime"] = modTime.Format(time.RFC3339)
	return models.Artifact{
		Timestamp:    time.Now(),
		CollectorID:  "mail",
		ArtifactType: "mail_message_body",
		Hostname:     hostname,
		EventTime:    eventTime,
		Data:         data,
		Metadata:     models.ArtifactMetadata{Success: true, SourcePath: path, CollectedAt: nowStr()},
	}
}

var mimeWordDecoder = &mime.WordDecoder{}

// decodeMimeHeader decodes RFC 2047 encoded-words (e.g. "=?UTF-8?B?...?=") in
// a header value. Falls back to the raw value on any error (e.g. a charset
// other than UTF-8/US-ASCII, which this decoder -- built with no
// CharsetReader -- cannot convert) rather than dropping the header.
func decodeMimeHeader(s string) string {
	if s == "" {
		return ""
	}
	if decoded, err := mimeWordDecoder.DecodeHeader(s); err == nil {
		return decoded
	}
	return s
}

// extractBodyText decodes an RFC 822 message body into readable text: for a
// single-part message it decodes the top-level Content-Transfer-Encoding;
// for multipart, it recurses into parts looking for the first text/plain,
// falling back to the first text/html. Charset conversion is NOT attempted --
// the standard library has no built-in decoder beyond UTF-8/US-ASCII -- so a
// part whose declared charset isn't UTF-8 is skipped rather than
// mis-decoded; the original bytes remain fully intact in the raw .emlx file
// regardless.
func extractBodyText(contentType, cte string, body io.Reader) (string, bool) {
	mediaType, params, err := mime.ParseMediaType(contentType)
	if err != nil {
		mediaType = "text/plain"
	}

	if strings.HasPrefix(mediaType, "multipart/") {
		boundary := params["boundary"]
		if boundary == "" {
			return "", false
		}
		return walkMultipart(multipart.NewReader(body, boundary))
	}

	raw, err := io.ReadAll(body)
	if err != nil {
		return "", false
	}
	decoded, ok := decodeTransferEncoding(raw, cte)
	if !ok {
		return "", false
	}
	return textIfUTF8(decoded)
}

func walkMultipart(mr *multipart.Reader) (string, bool) {
	htmlFallback := ""
	haveHTML := false
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			break
		}

		mediaType, params, err := mime.ParseMediaType(part.Header.Get("Content-Type"))
		if err != nil {
			mediaType = "text/plain"
		}

		if strings.HasPrefix(mediaType, "multipart/") {
			if boundary := params["boundary"]; boundary != "" {
				if text, ok := walkMultipart(multipart.NewReader(part, boundary)); ok {
					return text, true
				}
			}
			continue
		}

		raw, err := io.ReadAll(part)
		if err != nil {
			continue
		}
		decoded, ok := decodeTransferEncoding(raw, part.Header.Get("Content-Transfer-Encoding"))
		if !ok {
			continue
		}
		text, ok := textIfUTF8(decoded)
		if !ok {
			continue
		}

		if mediaType == "text/plain" {
			return text, true
		}
		if mediaType == "text/html" && !haveHTML {
			htmlFallback = text
			haveHTML = true
		}
	}
	return htmlFallback, haveHTML
}

func decodeTransferEncoding(raw []byte, cte string) ([]byte, bool) {
	switch strings.ToLower(strings.TrimSpace(cte)) {
	case "base64":
		decoded, err := base64.StdEncoding.DecodeString(string(bytes.Join(bytes.Fields(raw), nil)))
		if err != nil {
			return nil, false
		}
		return decoded, true
	case "quoted-printable":
		decoded, err := io.ReadAll(quotedprintable.NewReader(bytes.NewReader(raw)))
		if err != nil {
			return nil, false
		}
		return decoded, true
	default:
		return raw, true
	}
}

func textIfUTF8(b []byte) (string, bool) {
	if !utf8.Valid(b) {
		return "", false
	}
	return string(b), true
}
