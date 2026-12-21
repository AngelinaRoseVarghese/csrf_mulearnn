# CSRF Vulnerability Crawler

A small Python script that scans web pages, pulls out HTML forms, and checks whether they have CSRF protection tokens.

---

## Contents
1. [Overview](#overview)
2. [What CSRF Is](#what-csrf-is)
3. [How the Crawler Works](#how-the-crawler-works)
4. [Setup](#setup)
5. [Usage](#usage)
6. [Proof of Concept](#proof-of-concept)
7. [Prevention](#prevention)

---

## Overview

This repo has [crawler.py](file:///c:/Users/Amal/Documents/Crawler/crawler.py), a script that finds web forms missing CSRF protection tokens.

---

## What CSRF Is

Cross-Site Request Forgery tricks a logged-in user into doing something they didn't mean to do on a site they're already authenticated to.

How it goes:

1. The user logs into `bank.com` and gets a session cookie.
2. The attacker puts a forged request on their own page, like `/transfer?amount=1000&to=attacker`.
3. The user visits the attacker's page while still logged in.
4. The browser sends the request along with the user's cookies, so the server thinks the user did it.

What it can do: change passwords or emails, delete accounts, move money, or take over the whole app if the victim is an admin.

---

## How the Crawler Works

1. Fetches the URL with `requests`.
2. Parses the HTML with `BeautifulSoup`.
3. Grabs every `<form>` tag.
4. Looks at hidden inputs for common token names:
   - `csrf_token`
   - `csrfmiddlewaretoken`
   - `authenticity_token`
5. Prints a warning if a form has none of them.

---

## Setup

You need Python 3, `requests`, and `beautifulsoup4`.

```bash
python -m venv venv
.\venv\Scripts\Activate.ps1      # Windows PowerShell
.\venv\Scripts\activate.bat      # Windows CMD
source venv/bin/activate         # Linux/macOS

pip install requests beautifulsoup4
```

---

## Usage

### 1. Serve the PoC locally

```bash
python -m http.server 8000
```

Then [poc.html](file:///c:/Users/Amal/Documents/Crawler/poc.html) is at `http://localhost:8000/poc.html`.

### 2. Run the crawler

```bash
python crawler.py
```

Example run:

```text
Enter the URL to crawl: http://localhost:8000/poc.html?username=&password=
Form without CSRF token found:
csrf vulnerability detected
```

---

## Proof of Concept

[poc.html](file:///c:/Users/Amal/Documents/Crawler/poc.html) is just a plain login form:

```html
<form>
    <label for="username">Username:</label>
    <input type="text" id="username" name="username"><br><br>
    <label for="password">Password:</label>
    <input type="password" id="password" name="password"><br><br>
    <input type="submit" value="Sign in">
</form>
```

No hidden token field, so the crawler flags it.

---

## Prevention

1. **CSRF tokens** — Generate a random per-session token, put it in a hidden field on state-changing forms, and check it on submit.
2. **SameSite cookies** — Set `SameSite=Strict` or `SameSite=Lax` on session cookies so they aren't sent cross-site.
3. **Custom headers** — For AJAX/API calls, require something like `X-Requested-With` or `X-CSRF-Token`. Cross-site requests can't add those without a CORS preflight.
