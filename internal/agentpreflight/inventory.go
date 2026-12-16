package agentpreflight

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
)

// Inventory is the AI asset inventory derived from agent and MCP configs.
type Inventory struct {
	Target  string       `json:"target"`
	Files   []string     `json:"files"`
	Clients []string     `json:"clients"`
	Servers []ServerInfo `json:"servers"`
	Models  []string     `json:"models"`
}

// BuildInventory summarizes configs for inventory and AI-BOM output.
func BuildInventory(target string, cfgs []ParsedConfig, files []string) Inventory {
	inv := Inventory{Target: target, Files: files}
	clientSet := map[string]bool{}
	modelSet := map[string]bool{}
	for _, cfg := range cfgs {
		client := ClientName(cfg.Path)
		clientSet[client] = true
		collectModels(cfg.Root, modelSet)
	}
	inv.Servers = Servers(cfgs)
	for client := range clientSet {
		inv.Clients = append(inv.Clients, client)
	}
	for model := range modelSet {
		inv.Models = append(inv.Models, model)
	}
	sort.Strings(inv.Clients)
	sort.Strings(inv.Models)
	return inv
}

func collectModels(v any, out map[string]bool) {
	switch t := v.(type) {
	case map[string]any:
		for key, value := range t {
			switch strings.ToLower(key) {
			case "model", "modelid", "model_name", "defaultmodel", "default_model":
				switch mv := value.(type) {
				case string:
					if s := strings.TrimSpace(mv); s != "" {
						out[s] = true
					}
				case []any:
					for _, item := range mv {
						if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
							out[strings.TrimSpace(s)] = true
						}
					}
				}
			}
			collectModels(value, out)
		}
	case []any:
		for _, item := range t {
			collectModels(item, out)
		}
	}
}

// CycloneDX renders a deterministic CycloneDX 1.6 BOM with AI/ML components.
func CycloneDX(inv Inventory, cfgs []ParsedConfig, version string) map[string]any {
	components := []any{}
	dependencies := []any{}
	serverRefsByFile := map[string][]string{}
	modelSeen := map[string]bool{}
	for _, model := range inv.Models {
		ref := "model:" + slug(model)
		if modelSeen[ref] {
			continue
		}
		modelSeen[ref] = true
		components = append(components, map[string]any{
			"type":    "machine-learning-model",
			"bom-ref": ref,
			"name":    model,
			"properties": []any{
				prop("preflight:asset", "model"),
			},
		})
	}
	for _, cfg := range cfgs {
		ref := "agent-config:" + shortHash(FileHash(cfg)+cfg.Path)
		components = append(components, map[string]any{
			"type":    "application",
			"bom-ref": ref,
			"name":    ClientName(cfg.Path) + " config",
			"version": "unversioned",
			"hashes": []any{
				map[string]any{"alg": "SHA-256", "content": FileHash(cfg)},
			},
			"properties": []any{
				prop("preflight:asset", "agent"),
				prop("preflight:file", filepath.ToSlash(cfg.Path)),
				prop("preflight:format", cfg.Format),
			},
		})
		serverRefsByFile[cfg.Path] = append(serverRefsByFile[cfg.Path], ref)
	}
	for _, server := range inv.Servers {
		ref := "mcp-server:" + shortHash(CanonicalServerHash(server))
		component := map[string]any{
			"type":    "application",
			"bom-ref": ref,
			"name":    server.Name,
			"properties": []any{
				prop("preflight:asset", "mcp-server"),
				prop("preflight:file", filepath.ToSlash(server.File)),
				prop("preflight:transport", server.Transport),
				prop("preflight:pinned", fmt.Sprintf("%t", server.Pinned)),
			},
		}
		if server.Spec != "" {
			component["version"] = packageVersion(server.Spec)
			if purl := PackagePURL(server.SpecKind, server.Spec); purl != "" {
				component["purl"] = purl
			}
		} else if server.URL != "" {
			component["properties"] = append(component["properties"].([]any), prop("preflight:url", server.URL))
		}
		for _, key := range server.EnvKeys {
			component["properties"] = append(component["properties"].([]any), prop("preflight:env-key", key))
		}
		components = append(components, component)
		serverRefsByFile[server.File] = append(serverRefsByFile[server.File], ref)
	}
	seenDep := map[string]bool{}
	for _, cfg := range cfgs {
		ref := "agent-config:" + shortHash(FileHash(cfg)+cfg.Path)
		deps := []any{}
		for _, dep := range serverRefsByFile[cfg.Path] {
			if dep == ref || seenDep[ref+"->"+dep] {
				continue
			}
			seenDep[ref+"->"+dep] = true
			deps = append(deps, dep)
		}
		if len(deps) > 0 {
			dependencies = append(dependencies, map[string]any{"ref": ref, "dependsOn": deps})
		}
	}
	sort.SliceStable(components, func(i, j int) bool {
		ci, _ := components[i].(map[string]any)["bom-ref"].(string)
		cj, _ := components[j].(map[string]any)["bom-ref"].(string)
		return ci < cj
	})
	toolVersion := version
	if toolVersion == "" {
		toolVersion = "dev"
	}
	return map[string]any{
		"bomFormat":    "CycloneDX",
		"specVersion":  "1.6",
		"serialNumber": "urn:uuid:" + bomUUID(inv),
		"version":      1,
		"metadata": map[string]any{
			"tools": []any{
				map[string]any{"vendor": "Amirhosseing", "name": "agent-preflight", "version": toolVersion},
			},
			"component": map[string]any{
				"type": "application",
				"name": "agent-preflight",
				"properties": []any{
					prop("preflight:target", inv.Target),
					prop("preflight:clients", strings.Join(inv.Clients, ",")),
				},
			},
		},
		"components":   components,
		"dependencies": dependencies,
	}
}

func prop(name, value string) map[string]any {
	return map[string]any{"name": name, "value": value}
}

func packageVersion(spec string) string {
	if i := strings.LastIndex(spec, "@"); i > 0 {
		return spec[i+1:]
	}
	return "unversioned"
}

func shortHash(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])[:12]
}

func slug(value string) string {
	value = strings.ToLower(value)
	var b strings.Builder
	for _, r := range value {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_' {
			b.WriteRune(r)
		} else if r == '/' || r == ' ' || r == ':' {
			b.WriteByte('-')
		}
	}
	if b.Len() == 0 {
		return "unknown"
	}
	return b.String()
}

func bomUUID(inv Inventory) string {
	h := sha256.New()
	h.Write([]byte(inv.Target))
	for _, client := range inv.Clients {
		h.Write([]byte(client))
	}
	for _, server := range inv.Servers {
		h.Write([]byte(server.Name))
		h.Write([]byte(server.File))
	}
	sum := h.Sum(nil)
	hexed := hex.EncodeToString(sum)
	return hexed[0:8] + "-" + hexed[8:12] + "-5" + hexed[13:16] + "-a" + hexed[17:20] + "-" + hexed[20:32]
}
