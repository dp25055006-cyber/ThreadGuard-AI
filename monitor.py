import time
import requests
from datetime import datetime, timezone

# --- CONFIGURATION ---
ACCESS_TOKEN = "THAAWn5aRZBsilBYmJhWm5VOEFOekZAvZA0NVNk83aXJ1SjlJd3lCdG45MmRhTXRvUHdrSkpmd2lqb1dDcHFXWEFjN1RpSjNVZAFJpdXROWGpjODR3N0pteW9TOEh2Vm13cTR3ay05azBiRXphNlhNaEprcl9DbGxRcFpyaWdfbzNqWkNsT0Y4UVZA3QnlQdDIzU3Q0NjRfMHZAPUkpsQ1VrUVVVajJERjVKQQZDZD"  # Replace with your actual token
KEYWORDS = ["phishing", "scam", "ThreadGuardPhishingTest2026"]
CHECK_INTERVAL_SECONDS = 30

# In-memory storage to prevent duplicate alerts
processed_post_ids = set()

# Set monitoring boundary time right when server starts
monitoring_start_time = datetime.now(timezone.utc)
print(f"[*] ThreadGuard Monitor Started at: {monitoring_start_time.isoformat()}")

def parse_threads_timestamp(ts_string):
    """Converts Meta ISO timestamp to UTC datetime object safely."""
    try:
        return datetime.fromisoformat(ts_string.replace("+0000", "+00:00"))
    except Exception as e:
        print(f"[!] Timestamp Parse Error ({ts_string}): {e}")
        return None

def fetch_recent_posts(keyword):
    """Fetches recent posts matching a specific keyword with full safety checks."""
    url = "https://graph.threads.net/v1.0/keyword_search"
    params = {
        "q": keyword,
        "search_type": "RECENT",
        "fields": "id,username,text,timestamp",
        "access_token": ACCESS_TOKEN
    }
    try:
        response = requests.get(url, params=params, timeout=10)
        data = response.json()

        # Handle API Error Responses safely
        if "error" in data:
            print(f"[!] Meta API Error: {data['error'].get('message', 'Unknown error')}")
            return []

        if response.status_code == 200:
            return data.get("data", [])
        else:
            print(f"[!] HTTP Error ({response.status_code}): {response.text}")
            return []

    except requests.exceptions.RequestException as e:
        print(f"[!] Network Connection Issue: {e}")
        return []
    except Exception as e:
        print(f"[!] Unexpected Error during fetch: {e}")
        return []

def run_monitoring_cycle():
    """Runs a single monitoring scan across all keywords safely."""
    print(f"\n--- [Cycle Execution: {datetime.now(timezone.utc).strftime('%H:%M:%S UTC')}] ---")
    
    new_discoveries = []

    for keyword in KEYWORDS:
        posts = fetch_recent_posts(keyword)
        
        for post in posts:
            if not isinstance(post, dict):
                continue

            post_id = post.get("id")
            raw_timestamp = post.get("timestamp")

            # Validate required fields exist
            if not post_id or not raw_timestamp:
                continue

            post_time = parse_threads_timestamp(raw_timestamp)
            if not post_time:
                continue

            # Filter 1: Must be newer than monitoring start time
            if post_time <= monitoring_start_time:
                continue

            # Filter 2: Must not have been processed already
            if post_id in processed_post_ids:
                continue

            # Valid new discovery found
            processed_post_ids.add(post_id)
            new_discoveries.append(post)

    if not new_discoveries:
        print("[+] Scan complete: No new public posts found.")
    else:
        for item in new_discoveries:
            print(f"\n[🚨 NEW TARGET DISCOVERED]")
            print(f" -> Post ID:   {item.get('id')}")
            print(f" -> Username:  @{item.get('username', 'unknown')}")
            print(f" -> Timestamp: {item.get('timestamp')}")
            print(f" -> Content:   {item.get('text', '')}")

# --- MAIN LOOP ---
if __name__ == "__main__":
    while True:
        try:
            run_monitoring_cycle()
        except Exception as e:
            print(f"[!] Global Exception caught (preventing crash): {e}")
        
        time.sleep(CHECK_INTERVAL_SECONDS)