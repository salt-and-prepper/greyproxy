package sni

import (
	"fmt"
	"time"

	mdata "github.com/greyhavenhq/greyproxy/internal/gostcore/metadata"
	mdutil "github.com/greyhavenhq/greyproxy/internal/gostx/metadata/util"
)

type metadata struct {
	// readTimeout bounds the wait for the client's ClientHello (default 15s).
	readTimeout time.Duration
	// targetPort is the destination port; 0 (default) = the port the client
	// connected to, so a listener on :443 forwards to <server name>:443.
	targetPort int
}

func (h *sniHandler) parseMetadata(md mdata.Metadata) error {
	h.md.readTimeout = mdutil.GetDuration(md, "readTimeout")
	if h.md.readTimeout <= 0 {
		h.md.readTimeout = defaultClientHelloWait
	}

	h.md.targetPort = mdutil.GetInt(md, "targetPort")
	if h.md.targetPort < 0 || h.md.targetPort > 65535 {
		return fmt.Errorf("sni: targetPort %d out of range", h.md.targetPort)
	}

	return nil
}
