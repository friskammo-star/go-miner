package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	apiOrigin  = "https://api.rpow2.com"
	siteOrigin = "https://rpow2.com"
	cReset     = "\033[0m"
	cRed       = "\033[31m"
	cGreen     = "\033[32m"
	cYellow    = "\033[33m"
	cCyan      = "\033[36m"
	cDim       = "\033[2m"
)

type ChallengeResp struct {
	ChallengeID    string `json:"challenge_id"`
	NoncePrefix    string `json:"nonce_prefix"`
	DifficultyBits int    `json:"difficulty_bits"`
	ExpiresAt      string `json:"expires_at"`
}

type MintResp struct {
	Token struct {
		ID             string `json:"id"`
		ValueBaseUnits string `json:"value_base_units"`
	} `json:"token"`
}

func ts() string {
	return time.Now().UTC().Format("15:04:05.000")
}

func doReq(cookie, method, path, body string) (int, []byte, http.Header, error) {
	var bodyReader io.Reader
	if body != "" {
		bodyReader = strings.NewReader(body)
	}
	req, _ := http.NewRequest(method, apiOrigin+path, bodyReader)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Origin", siteOrigin)
	req.Header.Set("Referer", siteOrigin+"/")
	req.Header.Set("User-Agent", "rpow-ratetest/1.0")
	req.Header.Set("Cookie", cookie)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, data, resp.Header, nil
}

func trailingZeroBits(hash [32]byte) int {
	bits := 0
	for i := 31; i >= 0; i-- {
		b := hash[i]
		if b == 0 {
			bits += 8
			continue
		}
		for bit := uint(0); bit < 8; bit++ {
			if (b & (1 << bit)) == 0 {
				bits++
			} else {
				return bits
			}
		}
	}
	return bits
}

func mine(prefix []byte, difficulty int, workers int) (uint64, uint64) {
	type result struct {
		nonce uint64
	}
	found := make(chan result, 1)
	var totalHashes atomic.Uint64
	var done atomic.Bool

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(start uint64) {
			defer wg.Done()
			nonce := start
			stride := uint64(workers)
			buf := make([]byte, len(prefix)+8)
			copy(buf, prefix)
			local := uint64(0)
			for {
				if local&0xFFFF == 0 && done.Load() {
					break
				}
				binary.LittleEndian.PutUint64(buf[len(prefix):], nonce)
				hash := sha256.Sum256(buf)
				local++
				if trailingZeroBits(hash) >= difficulty {
					if done.CompareAndSwap(false, true) {
						totalHashes.Add(local)
						found <- result{nonce}
					}
					return
				}
				nonce += stride
			}
			totalHashes.Add(local)
		}(uint64(w))
	}
	r := <-found
	wg.Wait()
	return r.nonce, totalHashes.Load()
}

func main() {
	if len(os.Args) < 2 {
		fmt.Println("Usage: rpow-ratetest.exe <rpow_session=eyJ...>")
		os.Exit(1)
	}
	cookie := os.Args[1]
	workers := runtime.NumCPU()
	if workers > 8 {
		workers = 8
	}

	fmt.Printf("\n%s══════════════════════════════════════════════════════════════%s\n", cGreen, cReset)
	fmt.Printf("%s  RPOW Rate Limit Tester — 1 account, max speed%s\n", cGreen, cReset)
	fmt.Printf("%s  Workers: %d%s\n", cGreen, workers, cReset)
	fmt.Printf("%s══════════════════════════════════════════════════════════════%s\n\n", cGreen, cReset)

	fmt.Printf("%s%-12s  %-6s  %-10s  %-10s  %-8s  %s%s\n", cDim,
		"TIME", "CYCLE", "ACTION", "STATUS", "ELAPSED", "DETAILS", cReset)
	fmt.Printf("%s%s%s\n", cDim, strings.Repeat("─", 75), cReset)

	minted := 0
	lastMintTime := time.Time{}
	rateLimitCount := 0

	for cycle := 1; ; cycle++ {
		// ── GET CHALLENGE ──
		challengeStart := time.Now()
		var ch ChallengeResp
		var challengeOk bool
		for attempt := 1; ; attempt++ {
			status, data, headers, err := doReq(cookie, "POST", "/challenge", "")
			elapsed := time.Since(challengeStart)
			if err != nil {
				fmt.Printf("%s%s  #%-4d  CHALLENGE   %sERROR%s     %8s  %v\n",
					cReset, ts(), cycle, cRed, cReset, elapsed.Round(time.Millisecond), err)
				time.Sleep(5 * time.Second)
				continue
			}
			if status == 200 {
				json.Unmarshal(data, &ch)
				fmt.Printf("%s%s  #%-4d  CHALLENGE   %s200 OK%s    %8s  difficulty=%d\n",
					cReset, ts(), cycle, cGreen, cReset, elapsed.Round(time.Millisecond), ch.DifficultyBits)
				challengeOk = true
				break
			}
			if status == 401 {
				fmt.Printf("%s%s  #%-4d  CHALLENGE   %s401%s       %8s  COOKIE EXPIRED — stopping\n",
					cReset, ts(), cycle, cRed, cReset, elapsed.Round(time.Millisecond))
				return
			}
			retryAfter := headers.Get("Retry-After")
			fmt.Printf("%s%s  #%-4d  CHALLENGE   %s%d%s       %8s  attempt=%d retry-after=%s body=%s\n",
				cReset, ts(), cycle, cYellow, status, cReset, elapsed.Round(time.Millisecond),
				attempt, retryAfter, truncate(string(data), 80))
			if status == 429 {
				rateLimitCount++
				wait := 5 * time.Second
				if retryAfter != "" {
					var secs int
					fmt.Sscanf(retryAfter, "%d", &secs)
					if secs > 0 {
						wait = time.Duration(secs) * time.Second
					}
				}
				time.Sleep(wait)
			} else {
				time.Sleep(5 * time.Second)
			}
		}
		if !challengeOk {
			continue
		}

		// ── MINE ──
		prefix, _ := hex.DecodeString(ch.NoncePrefix)
		mineStart := time.Now()
		nonce, hashes := mine(prefix, ch.DifficultyBits, workers)
		mineElapsed := time.Since(mineStart)
		speed := float64(hashes) / mineElapsed.Seconds() / 1_000_000
		fmt.Printf("%s%s  #%-4d  MINED       %s✓%s         %8s  nonce=%d hashes=%d speed=%.2fMH/s\n",
			cReset, ts(), cycle, cGreen, cReset, mineElapsed.Round(time.Millisecond), nonce, hashes, speed)

		// ── MINT ──
		mintStart := time.Now()
		timeSinceLastMint := time.Duration(0)
		if !lastMintTime.IsZero() {
			timeSinceLastMint = time.Since(lastMintTime)
		}

		for mintAttempt := 1; ; mintAttempt++ {
			body := fmt.Sprintf(`{"challenge_id":"%s","solution_nonce":"%d"}`, ch.ChallengeID, nonce)
			status, data, headers, err := doReq(cookie, "POST", "/mint", body)
			elapsed := time.Since(mintStart)

			if err != nil {
				fmt.Printf("%s%s  #%-4d  MINT        %sERROR%s     %8s  %v\n",
					cReset, ts(), cycle, cRed, cReset, elapsed.Round(time.Millisecond), err)
				time.Sleep(5 * time.Second)
				continue
			}

			if status == 200 {
				var mr MintResp
				json.Unmarshal(data, &mr)
				minted++
				lastMintTime = time.Now()
				gap := "first"
				if timeSinceLastMint > 0 {
					gap = timeSinceLastMint.Round(time.Millisecond).String()
				}
				fmt.Printf("%s%s  #%-4d  MINT        %s200 OK%s    %8s  %sminted=%d  gap_since_last=%s  token=%s%s\n",
					cReset, ts(), cycle, cGreen, cReset, elapsed.Round(time.Millisecond),
					cGreen, minted, gap, mr.Token.ID[:8], cReset)
				break
			}

			retryAfter := headers.Get("Retry-After")

			if status == 429 {
				rateLimitCount++
				gap := "n/a"
				if timeSinceLastMint > 0 {
					gap = timeSinceLastMint.Round(time.Second).String()
				}
				fmt.Printf("%s%s  #%-4d  MINT        %s429 RATE%s  %8s  %sRATELIMIT #%d  gap=%s  retry-after=%s  attempt=%d%s\n",
					cReset, ts(), cycle, cRed, cReset, elapsed.Round(time.Millisecond),
					cYellow, rateLimitCount, gap, retryAfter, mintAttempt, cReset)

				wait := 60 * time.Second
				if retryAfter != "" {
					var secs int
					fmt.Sscanf(retryAfter, "%d", &secs)
					if secs > 0 {
						wait = time.Duration(secs) * time.Second
					}
				}
				fmt.Printf("%s%s  #%-4d  WAITING     %s⏳%s         %8s  sleeping %v before retry...\n",
					cReset, ts(), cycle, cYellow, cReset, "-", wait)
				time.Sleep(wait)
				continue
			}

			if status == 400 && strings.Contains(string(data), "ALREADY_CLAIMED") {
				minted++
				lastMintTime = time.Now()
				fmt.Printf("%s%s  #%-4d  MINT        %s400 CLAIMED%s %6s  already claimed (counted as success) minted=%d\n",
					cReset, ts(), cycle, cYellow, cReset, elapsed.Round(time.Millisecond), minted)
				break
			}

			if status == 401 {
				fmt.Printf("%s%s  #%-4d  MINT        %s401%s       %8s  COOKIE EXPIRED — stopping\n",
					cReset, ts(), cycle, cRed, cReset, elapsed.Round(time.Millisecond))
				return
			}

			fmt.Printf("%s%s  #%-4d  MINT        %s%d%s       %8s  body=%s\n",
				cReset, ts(), cycle, cRed, status, cReset, elapsed.Round(time.Millisecond), truncate(string(data), 80))
			time.Sleep(10 * time.Second)
		}
	}
}

func truncate(s string, max int) string {
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) > max {
		return s[:max] + "..."
	}
	return s
}
