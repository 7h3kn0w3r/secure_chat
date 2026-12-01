package main

import (
	"context"
	"encoding/json"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"chat.secure/backend/internal/api"
	"chat.secure/backend/internal/store"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8080", "Bind address (localhost only for onion forwarding)")
	flag.Parse()

	log.Printf("[*] Initializing Secure Chat Relay Backend...")
	memStore := store.NewMemoryStore()
	handler := api.NewHandler(memStore)

	mux := http.NewServeMux()
	handler.RegisterRoutes(mux)

	// Health check endpoint for Tor onion service monitoring
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		log.Printf("[+] HEALTH check from %s", r.RemoteAddr)
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"ok":true,"status":"ok","relay":"secure-chat"}`))
	})

	// FCT-1 rendezvous echo endpoint
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		nonce := q.Get("nonce")
		msg := q.Get("msg")
		log.Printf("[+] ECHO request from %s: nonce=%s msg=%s", r.RemoteAddr, nonce, msg)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"ok":    true,
			"nonce": nonce,
			"echo":  msg,
			"time":  time.Now().UTC().Format(time.RFC3339),
		})
	})

	server := &http.Server{
		Addr:           *addr,
		Handler:        mux,
		ReadTimeout:    15 * time.Second,
		WriteTimeout:   15 * time.Second,
		MaxHeaderBytes: 1 << 16,
	}

	go func() {
		log.Printf("[+] Secure Chat Backend listening on %s (Tor-accessible)", *addr)
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("[-] Server failed: %v", err)
		}
	}()

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)
	<-sigChan

	log.Println("[*] Shutting down backend cleanly...")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := server.Shutdown(ctx); err != nil {
		log.Printf("[-] Shutdown error: %v", err)
	}
	log.Println("[+] Backend shutdown complete.")
}
