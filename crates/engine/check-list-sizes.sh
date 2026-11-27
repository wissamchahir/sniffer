#!/usr/bin/env bash
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
catalogue="$root/crates/engine/src/lists/catalogue.rs"
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
failures=0

entries() {
	awk '
		/^\];/ { exit }
		function value(line) { sub(/^[^"]*"/, "", line); sub(/".*$/, "", line); return line }
		function bytes(line) { sub(/^.*Bytes::of\(/, "", line); sub(/\).*$/, "", line); gsub(/_/, "", line); return line }
		function flush() {
			if (key == "") return
			if (prefix != "") print "monthly\t" key "\t" sizes[1] "\t" prefix "\t" suffix "\t" unpacked
			else if (starts != "") print "page\t" key "\t" sizes[1] "\t" addresses[1] "\t" sizes[2] "\t" starts "\t" ends
			else if (count == 2) {
				print "plain\t" key " file\t" sizes[1] "\t" addresses[1]
				print "plain\t" key " checksum\t" sizes[2] "\t" addresses[2]
			} else print "plain\t" key "\t" sizes[1] "\t" addresses[1]
		}
		/^        key: "/ {
			flush()
			key = value($0); count = 0; measured = 0; prefix = ""; suffix = ""; starts = ""; ends = ""; unpacked = ""
		}
		/^ +(address: )?"https:/ { count += 1; addresses[count] = value($0) }
		/Bytes::of\(/ && !/unpacked:/ { measured += 1; sizes[measured] = bytes($0) }
		/^ +prefix: "/ { prefix = value($0) }
		/^ +suffix: "/ { suffix = value($0) }
		/^ +starts: "/ { starts = value($0) }
		/^ +ends: "/ { ends = value($0) }
		/^ +unpacked: Bytes::of\(/ { unpacked = bytes($0) }
		END { flush() }
	' "$catalogue"
}

fetch() {
	curl --silent --show-error --location --globoff --user-agent Sniffer \
		--output "$2" --write-out '%{http_code}' "$1" || true
}

report() {
	local title=$1 recorded=$2 live=$3
	if [[ $live =~ ^[0-9]+$ ]]; then
		awk -v title="$title" -v recorded="$recorded" -v live="$live" 'BEGIN {
			change = recorded == 0 ? 0 : (live - recorded) * 100 / recorded
			printf "%-26s %14d %14d %+8.2f%%\n", title, recorded, live, change
		}'
	else
		failures=$((failures + 1))
		printf '%-26s %14d %14s\n' "$title" "$recorded" "$live"
	fi
}

measure() {
	local address=$1 file=$2 status
	status=$(fetch "$address" "$file")
	if [[ $status == 200 ]]; then
		wc -c <"$file" | tr -d ' '
	else
		printf 'HTTP %s' "$status"
	fi
}

month_before() {
	local year=${1%-*} month=${1#*-}
	month=$((10#$month - 1))
	if ((month == 0)); then
		year=$((year - 1))
		month=12
	fi
	printf '%d-%02d' "$year" "$month"
}

printf 'Fetched with GET on %s\n' "$(date -u +%Y-%m-%dT%H:%MZ)"
printf '%-26s %14s %14s %9s\n' List Recorded Live Change
while IFS=$'\t' read -r kind title recorded first second third fourth; do
	file="$scratch/download"
	case $kind in
	plain)
		report "$title" "$recorded" "$(measure "$first" "$file")"
		;;
	page)
		report "$title page" "$recorded" "$(measure "$first" "$file")"
		link=$(grep -o "${third}[^\"' <>]*${fourth}" "$file" | head -n 1 || true)
		if [[ -n $link ]]; then
			report "$title file" "$second" "$(measure "$link" "$file")"
		else
			report "$title file" "$second" "no link on the page"
		fi
		;;
	monthly)
		month=$(date -u +%Y-%m)
		live=$(measure "$first$month$second" "$file")
		if [[ ! $live =~ ^[0-9]+$ ]]; then
			month=$(month_before "$month")
			live=$(measure "$first$month$second" "$file")
		fi
		report "$title ($month)" "$recorded" "$live"
		if [[ $live =~ ^[0-9]+$ ]]; then
			report "$title unpacked" "$third" "$(gunzip -c "$file" | wc -c | tr -d ' ')"
		else
			report "$title unpacked" "$third" "not downloaded"
		fi
		;;
	esac
	rm -f "$file"
done < <(entries)

if ((failures > 0)); then
	printf '%d downloads failed\n' "$failures" >&2
	exit 1
fi
