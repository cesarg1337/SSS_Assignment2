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
gh api search/repositories -X GET \
  -f q='language:python
        pushed:>2026-06-01
        stars:10..1000
        archived:false
        size:<50000' \
  -f per_page=100 \
  --paginate \
  --jq '.items[].full_name' > repos.txt

wc -l repos.txt
head -5 repos.txt
```

Shallow clone the repositories to prepare for search:
```bash
mkdir -p tmp_repos
while IFS= read -r repo; do
  dest="tmp_repos/${repo//\//_}"
  [ -d "$dest/.git" ] && continue
  git clone
    --depth 1 
    --single-branch "https://github.com/$repo" "$dest" \
    2>>clone-errors.log || echo "FAILED $repo" >> clone-failures.txt
done < repos.txt
```

You'll need the semgrep tool:
```bash
uv tool install semgrep
```