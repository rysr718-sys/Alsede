package main

import (
	"log"
	"net/http"
	"os"

	"backend/db"
	"backend/handlers"
)

func main() {
	db.Init()

	mux := http.NewServeMux()
	mux.HandleFunc("/api/register", handlers.Register)
	mux.HandleFunc("/api/login", handlers.Login)

	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}

	log.Printf("الخادم يعمل على المنفذ %s", port)
	log.Fatal(http.ListenAndServe(":"+port, mux))
}