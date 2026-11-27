#!/usr/bin/env bash
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
tables=${1:-"$root/crates/engine/src/lists/network-tables.json"}
own_choice="Sniffer's own choice, unmeasured"
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
failures=0
checked=0
chosen=0

fetch() {
	local address=$1 file
	file="$scratch/$(printf '%s' "$address" | shasum -a 256 | cut -c 1-32)"
	if [[ ! -e $file.status ]]; then
		curl --silent --show-error --location --globoff --user-agent Sniffer \
			--header 'Accept: application/rdap+json, application/json' \
			--output "$file" --write-out '%{http_code}' "$address" >"$file.status" 2>/dev/null || true
	fi
	printf '%s' "$file"
}

says() {
	local file=$1 text=$2
	{ jq -r '.. | strings' "$file" 2>/dev/null || cat "$file"; } | grep -qiF -- "$text"
}

fails() {
	failures=$((failures + 1))
	printf '%s\n' "$*"
}

sourced() {
	local row=$1 source=$2 date=$3
	if [[ -z $source || -z $date ]]; then
		fails "$row: names no source or no date"
		return 1
	fi
	if [[ $source == "$own_choice" ]]; then
		chosen=$((chosen + 1))
		return 1
	fi
	checked=$((checked + 1))
}

answered() {
	local row=$1 address=$2 file=$3 status
	status=$(cat "$file.status")
	if [[ $status != 200 ]]; then
		fails "$row: $address answered HTTP $status"
		return 1
	fi
}

printf 'Checking %s on %s\n' "$tables" "$(date -u +%Y-%m-%dT%H:%MZ)"

while IFS=$'\x1f' read -r table company network holder source date ripestat_holder; do
	row="$table $company AS$network"
	sourced "$row" "$source" "$date" || continue
	file=$(fetch "$source")
	if answered "$row" "$source" "$file"; then
		if ! jq -e --argjson network "$network" \
			'(.startAutnum // $network) <= $network and $network <= (.endAutnum // $network)' \
			"$file" >/dev/null 2>&1; then
			fails "$row: $source is no record of AS$network"
		fi
		if ! says "$file" "$holder"; then
			fails "$row: $source no longer says \"$holder\""
		fi
	fi
	overview="https://stat.ripe.net/data/as-overview/data.json?resource=AS$network"
	file=$(fetch "$overview")
	if answered "$row" "$overview" "$file"; then
		named=$(jq -r '.data.holder // ""' "$file")
		if ! grep -qiF -- "$ripestat_holder" <<<"$named"; then
			fails "$row: RIPEstat names \"$named\", not \"$ripestat_holder\""
		fi
	fi
done < <(jq -r '.networks[] | [.table, .company, (.network | tostring), .holder, .source, .checked, (.["ripestat-holder"] // .holder)] | join("\u001f")' "$tables")

while IFS=$'\x1f' read -r table word source date; do
	row="$table $word"
	sourced "$row" "$source" "$date" || continue
	file=$(fetch "$source")
	if answered "$row" "$source" "$file" && ! says "$file" "$word"; then
		fails "$row: $source no longer says \"$word\""
	fi
done < <(jq -r '.words[] | [.table, .word, .source, .checked] | join("\u001f")' "$tables")

while IFS=$'\x1f' read -r table value source date; do
	row="$table $value"
	sourced "$row" "$source" "$date" || continue
	file=$(fetch "$source")
	if answered "$row" "$source" "$file" && ! says "$file" "$value"; then
		fails "$row: $source no longer says \"$value\""
	fi
done < <(jq -r '.caps[] | [.table, (.["hundredths-of-a-percent"] | tostring), .source, .checked] | join("\u001f")' "$tables")

printf '%d rows checked against their sources, %d rows are %s\n' "$checked" "$chosen" "$own_choice"
if ((failures > 0)); then
	printf '%d checks no longer hold\n' "$failures" >&2
	exit 1
fi
