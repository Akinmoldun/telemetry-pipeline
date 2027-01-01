package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
)

func main() {
	cmd := flag.String("cmd", "", "command: register-device | revoke | verify-chain")
	device := flag.String("device", "", "device id")
	key := flag.String("key", "default", "key id")
	pubkey := flag.String("pubkey", "", "device public key (hex)")
	server := flag.String("server", "http://localhost:8080", "server url")
	token := flag.String("token", os.Getenv("OPERATOR_TOKEN"), "operator token")
	flag.Parse()

	switch *cmd {
	case "register-device":
		body := map[string]any{"device_id": *device, "key_id": *key, "public_key": *pubkey}
		b, _ := json.Marshal(body)
		req, _ := http.NewRequest("POST", *server+"/v1/admin/devices", bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+*token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		if resp.StatusCode >= 400 {
			fmt.Printf("error %d: %s\n", resp.StatusCode, string(raw))
			os.Exit(1)
		}
		var out map[string]any
		json.Unmarshal(raw, &out)
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.Encode(out)
	case "revoke":
		body := map[string]any{"key_id": *key}
		b, _ := json.Marshal(body)
		req, _ := http.NewRequest("POST", *server+"/v1/admin/devices/"+*device+"/revoke", bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+*token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
		defer resp.Body.Close()
		if resp.StatusCode >= 400 {
			raw, _ := io.ReadAll(resp.Body)
			fmt.Printf("error %d: %s\n", resp.StatusCode, string(raw))
			os.Exit(1)
		}
		fmt.Println("revoked")
	case "verify-chain":
		req, _ := http.NewRequest("GET", *server+"/v1/admin/verify-chain?device_id="+*device, nil)
		req.Header.Set("Authorization", "Bearer "+*token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		fmt.Println(string(raw))
		if resp.StatusCode >= 400 {
			os.Exit(1)
		}
		var out map[string]any
		if err := json.Unmarshal(raw, &out); err == nil {
			if ok, _ := out["ok"].(bool); !ok {
				os.Exit(1)
			}
		}
	default:
		fmt.Println("usage: admin -cmd register-device|revoke|verify-chain -device <id> [-pubkey <hex>]")
	}
}
