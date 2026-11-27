#!/usr/bin/env bash
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
destination="$root/crates/engine/src/location/geonames-cities5000.tsv"
address=https://download.geonames.org/export/dump/cities5000.zip
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT

curl --silent --show-error --location --fail --user-agent Sniffer \
	--dump-header "$scratch/headers" --output "$scratch/cities5000.zip" "$address"
unzip -q "$scratch/cities5000.zip" -d "$scratch/unpacked"

taken=$(tr -d '\r' <"$scratch/headers" | awk '
	tolower($1) == "last-modified:" {
		months = "JanFebMarAprMayJunJulAugSepOctNovDec"
		date = sprintf("%04d-%02d-%02d", $5, (index(months, $4) + 2) / 3, $3)
	}
	END { print date }')
if [[ ! $taken =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]]; then
	echo "zones.sh: $address sent no Last-Modified date" >&2
	exit 1
fi

{
	printf 'GeoNames\tcities5000\t%s\n' "$taken"
	awk -F'\t' '{ print $9 "\t" $5 "\t" $6 "\t" $18 }' "$scratch/unpacked/cities5000.txt" |
		LC_ALL=C sort -t "$(printf '\t')" -k1,1 -k4,4 -k2,2n -k3,3n
} >"$scratch/result.tsv"

rows=$(($(wc -l <"$scratch/result.tsv") - 1))
if ((rows < 1)); then
	echo "zones.sh: $address held no city" >&2
	exit 1
fi
mv "$scratch/result.tsv" "$destination"
echo "$destination: $rows cities taken $taken"
