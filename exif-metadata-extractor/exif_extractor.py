#!/usr/bin/env python3
"""
EXIF Metadata Extractor

Extracts EXIF metadata from image files - useful for OSINT investigations,
digital forensics, and privacy auditing (e.g. checking whether a photo
you're about to publish leaks GPS coordinates, device info, or timestamps).

Usage:
    python exif_extractor.py photo.jpg
    python exif_extractor.py photo.jpg --json
    python exif_extractor.py ./photos/ --recursive
    python exif_extractor.py photo.jpg --strip cleaned_photo.jpg
"""

import argparse
import json
import os
import sys
from datetime import datetime
from fractions import Fraction

from PIL import Image
from PIL.ExifTags import TAGS, GPSTAGS

SUPPORTED_EXTENSIONS = {".jpg", ".jpeg", ".tiff", ".tif", ".png", ".webp"}


def _convert_to_degrees(value):
    """Convert GPS coordinates from (degrees, minutes, seconds) to decimal degrees."""
    d, m, s = value
    d = float(d)
    m = float(m)
    s = float(s)
    return d + (m / 60.0) + (s / 3600.0)


def extract_gps(exif_data):
    """Pull latitude/longitude out of raw EXIF GPSInfo, if present."""
    gps_raw = exif_data.get("GPSInfo")
    if not gps_raw:
        return None

    gps = {}
    for key, val in gps_raw.items():
        tag_name = GPSTAGS.get(key, key)
        gps[tag_name] = val

    try:
        lat = _convert_to_degrees(gps["GPSLatitude"])
        if gps.get("GPSLatitudeRef") in ("S", "s"):
            lat = -lat
        lon = _convert_to_degrees(gps["GPSLongitude"])
        if gps.get("GPSLongitudeRef") in ("W", "w"):
            lon = -lon
        return {
            "latitude": round(lat, 6),
            "longitude": round(lon, 6),
            "maps_url": f"https://www.google.com/maps?q={lat:.6f},{lon:.6f}",
        }
    except (KeyError, TypeError, ZeroDivisionError):
        return None


def _serialize(value):
    """Make EXIF values JSON/print friendly."""
    if isinstance(value, bytes):
        try:
            return value.decode(errors="replace")
        except Exception:
            return repr(value)
    if isinstance(value, Fraction):
        return float(value)
    if isinstance(value, tuple):
        return [_serialize(v) for v in value]
    return value


def extract_metadata(filepath):
    """Extract all readable EXIF metadata from a single image file."""
    result = {
        "file": os.path.basename(filepath),
        "path": os.path.abspath(filepath),
        "file_size_bytes": os.path.getsize(filepath),
    }

    try:
        with Image.open(filepath) as img:
            result["format"] = img.format
            result["dimensions"] = f"{img.width}x{img.height}"

            raw_exif = img._getexif() if hasattr(img, "_getexif") else None
            if not raw_exif:
                result["exif_found"] = False
                return result

            exif_data = {}
            for tag_id, value in raw_exif.items():
                tag = TAGS.get(tag_id, tag_id)
                exif_data[tag] = value

            result["exif_found"] = True

            interesting_fields = [
                "Make", "Model", "Software", "DateTime", "DateTimeOriginal",
                "DateTimeDigitized", "ExposureTime", "FNumber", "ISOSpeedRatings",
                "FocalLength", "Orientation", "Artist", "Copyright",
                "LensModel", "ImageDescription",
            ]
            metadata = {}
            for field in interesting_fields:
                if field in exif_data:
                    metadata[field] = _serialize(exif_data[field])
            result["metadata"] = metadata

            gps = extract_gps(exif_data)
            if gps:
                result["gps_location"] = gps
                result["privacy_warning"] = "This image contains embedded GPS coordinates."

    except Exception as e:
        result["error"] = str(e)

    return result


def print_report(data):
    print("\n" + "=" * 60)
    print(f"File: {data['file']}")
    print("=" * 60)

    if "error" in data:
        print(f"  [!] Could not process file: {data['error']}")
        return

    print(f"  Format:     {data.get('format', 'N/A')}")
    print(f"  Dimensions: {data.get('dimensions', 'N/A')}")
    print(f"  Size:       {data['file_size_bytes']:,} bytes")

    if not data.get("exif_found"):
        print("  No EXIF metadata found in this file.")
        return

    metadata = data.get("metadata", {})
    if metadata:
        print("\n  EXIF fields:")
        for key, value in metadata.items():
            print(f"    {key}: {value}")
    else:
        print("\n  EXIF block present but no notable fields extracted.")

    if "gps_location" in data:
        gps = data["gps_location"]
        print(f"\n  [!] GPS LOCATION FOUND:")
        print(f"      Latitude:  {gps['latitude']}")
        print(f"      Longitude: {gps['longitude']}")
        print(f"      Map:       {gps['maps_url']}")
        print(f"      {data['privacy_warning']}")


def strip_metadata(filepath, output_path):
    """Save a copy of the image with all EXIF metadata removed (privacy cleanup)."""
    with Image.open(filepath) as img:
        data = list(img.getdata())
        clean_img = Image.new(img.mode, img.size)
        clean_img.putdata(data)
        clean_img.save(output_path)
    print(f"\n[+] Cleaned image (metadata stripped) saved to: {output_path}")


def gather_files(path, recursive):
    if os.path.isfile(path):
        return [path]

    files = []
    if recursive:
        for root, _, names in os.walk(path):
            for name in names:
                if os.path.splitext(name)[1].lower() in SUPPORTED_EXTENSIONS:
                    files.append(os.path.join(root, name))
    else:
        for name in os.listdir(path):
            full = os.path.join(path, name)
            if os.path.isfile(full) and os.path.splitext(name)[1].lower() in SUPPORTED_EXTENSIONS:
                files.append(full)
    return sorted(files)


def main():
    parser = argparse.ArgumentParser(description="Extract EXIF metadata from image files.")
    parser.add_argument("path", help="Path to an image file or a directory of images")
    parser.add_argument("--recursive", action="store_true", help="Recurse into subdirectories")
    parser.add_argument("--json", action="store_true", help="Output results as JSON instead of a text report")
    parser.add_argument("--strip", metavar="OUTPUT_PATH", help="Save a metadata-stripped copy of a single image")
    args = parser.parse_args()

    if not os.path.exists(args.path):
        print(f"[!] Path not found: {args.path}")
        sys.exit(1)

    if args.strip:
        if not os.path.isfile(args.path):
            print("[!] --strip requires a single image file, not a directory.")
            sys.exit(1)
        strip_metadata(args.path, args.strip)
        return

    files = gather_files(args.path, args.recursive)
    if not files:
        print("[!] No supported image files found.")
        sys.exit(1)

    all_results = [extract_metadata(f) for f in files]

    if args.json:
        print(json.dumps(all_results, indent=2, default=str))
    else:
        for result in all_results:
            print_report(result)
        print("\n" + "=" * 60)
        print(f"Processed {len(all_results)} file(s).")
        gps_count = sum(1 for r in all_results if "gps_location" in r)
        if gps_count:
            print(f"[!] {gps_count} file(s) contain embedded GPS location data.")
        print("=" * 60)


if __name__ == "__main__":
    main()
