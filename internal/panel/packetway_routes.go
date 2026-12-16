package panel

import (
	"net/http"
	"net/url"
)

func (w *webServer) packetwayRoutes() []route {
	var routes []route
	for _, item := range []struct {
		path, title string
		handler     http.HandlerFunc
	}{
		{"routing", "Service routing", w.p.packetwayRouting},
		{"edge-quality", "Resolver edge quality", w.p.packetwayEdgeQuality},
		{"costs", "Provider costs", w.p.packetwayCosts},
		{"reports", "Public status and private reports", w.p.packetwayReports},
	} {
		methods := []string{"GET", "PUT"}
		if item.path == "reports" {
			methods = append(methods, "POST")
		}
		for _, method := range methods {
			routes = append(routes, route{Method: method, Path: "/packetway/" + item.path, Title: item.title, Group: "PacketWay", Auth: "admin", h: item.handler})
		}
	}
	return routes
}

// Existing portal and admin paths take priority over the optional page.
func (w *webServer) mountPacketway(main *http.ServeMux) {
	for _, path := range []string{"/public", "/public/"} {
		_, pattern := main.Handler(&http.Request{Method: "GET", URL: &url.URL{Path: path}})
		if pattern == "/public" || pattern == "/public/" {
			return
		}
	}
	main.HandleFunc("/public", w.p.packetwayPublic)
	main.HandleFunc("/public/", w.p.packetwayPublic)
}
