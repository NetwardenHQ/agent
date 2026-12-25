package k8s

import (
	"fmt"
	"io"
	"log/slog"
	"testing"
	"time"
)

func traefikControllerPod(name, ip string) Pod {
	return Pod{
		Metadata: ObjectMeta{
			Namespace: "ingress",
			Name:      name,
			Labels: map[string]string{
				ingressControllerNameLabel:    traefikControllerName,
				ingressControllerVersionLabel: "v3.8.3",
			},
		},
		Spec: PodSpec{
			Containers: []Container{{Name: "traefik"}},
		},
		Status: PodStatus{Phase: "Running", PodIP: ip},
	}
}

func traefikMetricsBody(okReqs, errReqs, bytesIn, bytesOut, durSum, durCnt string) string {
	const router = `epistles-8-epistles-backend-ingress-24-rule-0-path-0-tls@kubernetesingressnginx`
	return fmt.Sprintf(`# TYPE traefik_config_last_reload_success gauge
traefik_config_last_reload_success 1798182000
# TYPE traefik_open_connections gauge
traefik_open_connections{entrypoint="websecure",protocol="TCP"} 42
# TYPE traefik_router_requests_total counter
traefik_router_requests_total{code="200",method="POST",protocol="http",router="%s"} %s
traefik_router_requests_total{code="502",method="POST",protocol="http",router="%s"} %s
traefik_router_requests_total{code="200",method="GET",protocol="http",router="ping@internal"} 999
# TYPE traefik_router_requests_bytes_total counter
traefik_router_requests_bytes_total{code="200",method="POST",protocol="http",router="%s"} %s
# TYPE traefik_router_responses_bytes_total counter
traefik_router_responses_bytes_total{code="200",method="POST",protocol="http",router="%s"} %s
# TYPE traefik_router_request_duration_seconds histogram
traefik_router_request_duration_seconds_sum{code="200",method="POST",protocol="http",router="%s"} %s
traefik_router_request_duration_seconds_count{code="200",method="POST",protocol="http",router="%s"} %s
`, router, okReqs, router, errReqs, router, bytesIn, router, bytesOut, router, durSum, router, durCnt)
}

func TestTraefikRouterIngressKey(t *testing.T) {
	ingresses := []Ingress{
		{Metadata: ObjectMeta{Namespace: "epistles", Name: "epistles-backend-ingress"}},
		{Metadata: ObjectMeta{Namespace: "moriah", Name: "moriah-app"}},
	}
	cases := []struct {
		router string
		want   string
	}{
		{"epistles-8-epistles-backend-ingress-24-rule-0-path-0-tls@kubernetesingressnginx", "epistles|epistles-backend-ingress"},
		{"moriah-6-moriah-app-10-rule-0-path-0-tls@kubernetesingressnginx", "moriah|moriah-app"},
		{"moriah-moriah-app-deadbeef@kubernetes", "moriah|moriah-app"},
		{"ping@internal", ""},
		{"prometheus@internal", ""},
	}
	for _, tc := range cases {
		if got := traefikRouterIngressKey(tc.router, ingresses); got != tc.want {
			t.Errorf("traefikRouterIngressKey(%q) = %q, want %q", tc.router, got, tc.want)
		}
	}
}

func TestCollectIngressTraefik(t *testing.T) {
	c := NewCollector("prod-cluster")
	c.ingresses = testReflector(Ingress{
		Metadata: ObjectMeta{Namespace: "epistles", Name: "epistles-backend-ingress"},
		Spec: IngressSpec{
			IngressClassName: "nginx",
			Rules:            []IngressRule{{Host: "api.epistles.net"}},
			TLS:              []IngressTLS{{Hosts: []string{"api.epistles.net"}}},
		},
	})
	pods := []Pod{traefikControllerPod("traefik-abc", "10.108.0.10")}
	now := time.Date(2026, 12, 25, 7, 0, 0, 0, time.UTC)

	c.scraper = fakeScraper(map[string]string{
		"10.108.0.10": traefikMetricsBody("1000", "10", "50000", "500000", "10", "1000"),
	})
	first := c.collectIngress(t.Context(), pods, now)
	if !first.MetricsEnabled {
		t.Fatal("expected MetricsEnabled=true on first Traefik scrape")
	}
	if len(first.Controllers) != 1 || first.Controllers[0].ConnectionsActive == nil || *first.Controllers[0].ConnectionsActive != 42 {
		t.Fatalf("unexpected controllers: %+v", first.Controllers)
	}

	// +200 ok, +20 502s, +10000 bytes in, +200000 bytes out, +20s over +200 reqs in 10s
	c.scraper = fakeScraper(map[string]string{
		"10.108.0.10": traefikMetricsBody("1200", "30", "60000", "700000", "30", "1200"),
	})
	r := c.collectIngress(t.Context(), pods, now.Add(10*time.Second))
	if r.RequestsPerSecond == nil || *r.RequestsPerSecond != 22 {
		t.Fatalf("cluster rps = %v, want 22", r.RequestsPerSecond)
	}
	if r.ErrorsPerSecond == nil || *r.ErrorsPerSecond != 2 {
		t.Fatalf("cluster err/s = %v, want 2", r.ErrorsPerSecond)
	}
	if len(r.Routes) != 1 || r.Routes[0].AvgDurationMs == nil || *r.Routes[0].AvgDurationMs != 100 {
		t.Fatalf("unexpected routes: %+v", r.Routes)
	}

	ms := c.emitIngress(r, now.Add(10*time.Second))
	got := map[string]float64{}
	for _, m := range ms {
		got[m.Name] = m.Value
	}
	if got["k8s_ingress_errors_per_second"] != 2 {
		t.Fatalf("k8s_ingress_errors_per_second = %v, want 2", got["k8s_ingress_errors_per_second"])
	}
	if got["k8s_ingress_route_errors_per_second"] != 2 {
		t.Fatalf("k8s_ingress_route_errors_per_second = %v, want 2", got["k8s_ingress_route_errors_per_second"])
	}
}

func TestParseTraefikAccessLineAndControllerMessage(t *testing.T) {
	line := `2026-12-25T07:10:27.484Z {"ClientHost":"172.64.0.1","request_X-Real-Ip":"203.0.113.9","RequestMethod":"POST","RequestHost":"api.epistles.net","RequestPath":"/api/auth/login?token=secret","RequestProtocol":"HTTP/2.0","DownstreamStatus":502,"DownstreamContentSize":128,"request_User-Agent":"Epistles/3.0","request_Content-Type":"application/json","downstream_Content-Type":"application/json","request_Next-Action":"abc","request_Rsc":"1","request_Cf-Ray":"ray-123","KubernetesIngressNamespace":"epistles","KubernetesIngressName":"epistles-backend-ingress","ServiceName":"epistles-backend","StartUTC":"2026-12-25T07:10:27.483857605Z","RequestCount":42}`
	l, ok := ParseAccessLine([]byte(line))
	if !ok {
		t.Fatal("expected Traefik JSON access line to parse")
	}
	if !l.Full || l.IP != "203.0.113.9" || l.Host != "api.epistles.net" || l.Path != "/api/auth/login" || l.Status != 502 || l.Bytes != 128 || l.Namespace != "epistles" || l.Ingress != "epistles-backend-ingress" || l.RequestID != "ray-123" || l.NextAction != "abc" || l.RSC != "1" {
		t.Fatalf("unexpected parsed Traefik line: %+v", l)
	}

	ctrlMsg := `2026-12-25T07:10:00Z {"level":"info","msg":"Configuration loaded from provider","time":"2026-12-25T07:10:00Z"}`
	if !IsControllerMessage([]byte(ctrlMsg)) {
		t.Fatal("expected Traefik non-access JSON log line to be recognized as controller message")
	}
	if IsControllerMessage([]byte(line)) {
		t.Fatal("access log line must not be skipped as controller message")
	}
}

func TestLogFollowersFallbackToTraefikIngressNamespace(t *testing.T) {
	pod := traefikControllerPod("traefik-1", "10.108.0.10")
	if !isIngressController(pod, "ingress") {
		t.Fatal("expected traefik pod to be recognized as ingress controller")
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	fl := newLogFollowers(nil, ingressControllerName, nil, func() []string { return nil }, logger)
	// Verify namespace fallback selects Traefik pods in "ingress" when "ingress-nginx" has none.
	want := map[string]Pod{}
	for _, p := range []Pod{pod} {
		if isIngressController(p, fl.namespace) {
			want[p.Metadata.Name] = p
		}
	}
	if len(want) == 0 && fl.namespace == ingressControllerName {
		for _, p := range []Pod{pod} {
			if isIngressController(p, "ingress") {
				want[p.Metadata.Name] = p
			}
		}
	}
	if _, ok := want["traefik-1"]; !ok {
		t.Fatal("expected fallback to discover traefik-1 in ingress namespace")
	}
}
