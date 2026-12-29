package relink_test

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"

	relink "github.com/laiwf94/relink/sdk/go"
)

func Example() {
	ctx := context.Background()
	c := relink.NewClient("https://relink.example.com", os.Getenv("RELINK_KEY"))

	link, err := c.CreateLink(ctx, relink.CreateLink{
		URL:  relink.Some("https://example.com/spring"),
		Tags: relink.Some([]string{"spring"}),
	})
	if err != nil {
		log.Fatal(err)
	}

	// Change it only if nobody else has since: a 412 precondition_failed otherwise.
	_, err = c.UpdateLink(ctx, relink.KeyOf(link), relink.PatchLink{Enabled: relink.Some(false)},
		relink.WithIfMatch(c.ETagOf(link)))
	if errors.Is(err, relink.ErrorCodePreconditionFailed) {
		log.Print("changed by someone else; read it again")
	}

	for l, err := range c.IterLinks(ctx, relink.ListLinksParams{Tag: "spring"}) {
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(l.ShortURL)
	}

	var apiErr *relink.APIError
	if _, err := c.GetLink(ctx, relink.Code("missing")); errors.As(err, &apiErr) {
		fmt.Println(apiErr.Code, apiErr.RequestID)
	}
}
