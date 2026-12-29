package main

import (
	"context"
	"fmt"
	"log"
	"os"

	"signari.dev/sdk/go/signariadmin"
)

func main() {
	c := &signariadmin.Client{
		Endpoint: os.Getenv("SIGNARI_ADMIN_URL"),
		Token:    os.Getenv("GROUP_TOKEN"),
	}
	id := os.Getenv("GROUP_ID")
	if c.Endpoint == "" || c.Token == "" || id == "" {
		log.Fatal("Set SIGNARI_ADMIN_URL, GROUP_TOKEN and GROUP_ID.")
	}

	ctx := context.Background()
	_, version, err := c.GetGroupsGroupID(ctx, id)
	if err != nil {
		log.Fatal(err)
	}
	_, _, err = c.PatchGroupsGroupID(ctx, id,
		signariadmin.PatchGroupsGroupIDRequest{DisplayName: signariadmin.Ptr("Platform")},
		signariadmin.IfMatch(version))
	if signariadmin.IsConflict(err) {
		log.Fatal("The configuration changed. Read the group again before editing.")
	}
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("Renamed the group to Platform.")
}
