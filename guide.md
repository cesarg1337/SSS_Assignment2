Get possible candidates from GitHub using the Repository Search API tool, this limits results to first 1000 but that should be sufficient for a demo and proof of concept.

I used the GitHub CLI tool (gh) and all instructions follow, so ensure you have it installed on a Linux system (done in Ubuntu 26.04 LTS).

Authenticate:
```bash
gh auth status

# If not logged in
gh auth login
```

Get the names of the repositories:
```bash
gh search repos \
    'language:python 
    pushed:<2023-01-01 
    stars:10..1000 
    archived:false 
    size:<50000' \
  --limit 200 \
  --json fullName,stargazersCount \
  --jq '.[].fullName' > repos.txt
```

You'll need the semgrep tool:
```bash
uv tool install semgrep
```