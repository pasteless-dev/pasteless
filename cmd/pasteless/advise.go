package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/pasteless-dev/pasteless/internal/advise"
)

// runAdvise is `pasteless advise --model NAME`: an advice command that asks a model through
// the OpenAI chat API (ADR 0016). It reads the input on stdin, and writes the advice on stdout.
func runAdvise(args []string) {
	fs := flag.NewFlagSet("advise", flag.ExitOnError)
	model := fs.String("model", "", "the name of the model, as the server knows it (required)")
	url := fs.String("url", advise.DefaultURL, "the chat completions URL (default: Ollama on this machine)")
	timeout := fs.Duration("timeout", 25*time.Second, "the time to wait for the model. Keep it below the time that the advisor waits for advice")
	remote := fs.Bool("allow-remote", false, "allow a URL that is not on this machine: the review content goes there")
	printPrompt := fs.Bool("print-prompt", false, "print the request for the model, and do not call it")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: pasteless advise --model NAME [flags] < input.json")
		fs.PrintDefaults()
	}
	fs.Parse(args)
	if fs.NArg() != 0 || *model == "" {
		fs.Usage()
		os.Exit(2)
	}
	log.SetFlags(0)
	log.SetPrefix("pasteless advise: ")
	in, err := advise.Read(os.Stdin)
	if err != nil {
		log.Print(err)
		os.Exit(2)
	}
	if !*remote && !advise.IsLocal(*url) {
		log.Printf("%s is not on this machine. The review would go there. Use --allow-remote if you want it.", *url)
		os.Exit(2)
	}
	body, err := advise.ChatRequest(*model, in)
	if err != nil {
		log.Fatal(err)
	}
	if *printPrompt {
		var out json.RawMessage = body
		b, _ := json.MarshalIndent(out, "", "  ")
		fmt.Printf("%s\n", b)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	text, err := advise.Ask(ctx, *url, body)
	if err != nil {
		log.Fatal(err)
	}
	answer, err := advise.ParseObject(text)
	if err != nil {
		log.Fatal(err)
	}
	a, err := advise.MakeAdvice(answer, in, *model)
	if err != nil {
		log.Fatal(err)
	}
	if err := json.NewEncoder(os.Stdout).Encode(a); err != nil {
		log.Fatal(err)
	}
}
