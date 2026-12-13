package main

import (
	"crypto/tls"
	"fmt"
	"net/http"

	"github.com/gin-gonic/gin"
)

func main() {
	r := gin.Default()
	r.GET("/u", func(c *gin.Context) {
		q := fmt.Sprintf("SELECT * FROM users WHERE name = '%s'", c.Query("name"))
		db.Query(q)
	})
	http.DefaultTransport.(*http.Transport).TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	r.Run()
}
