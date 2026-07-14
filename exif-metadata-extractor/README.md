# EXIF Metadata Extractor

**Intern ID:** CITS6657

A Python tool that extracts EXIF metadata from images — camera make/model,
timestamps, exposure settings, and, notably, embedded GPS coordinates. It
also includes a "strip" mode to produce a metadata-free copy of an image
before sharing it publicly. Useful for OSINT investigations, digital
forensics, and personal privacy auditing.

## Features

- Extracts common EXIF fields: camera make/model, software, timestamps,
  exposure time, aperture, ISO, focal length, artist/copyright tags
- Decodes embedded GPS coordinates into decimal degrees and a
  ready-to-click Google Maps link
- Flags a clear privacy warning when GPS data is found
- Batch mode: scan a whole folder (optionally recursive)
- JSON output mode for feeding into other tools/reports
- `--strip` mode to save a clean, metadata-free copy of an image

## Requirements

```bash
pip install Pillow
```

## Usage

```bash
# Single image, human-readable report
python exif_extractor.py photo.jpg

# JSON output (useful for scripting/reporting)
python exif_extractor.py photo.jpg --json

# Scan a whole directory
python exif_extractor.py ./photos/

# Recurse into subdirectories
python exif_extractor.py ./photos/ --recursive

# Strip all metadata and save a clean copy
python exif_extractor.py photo.jpg --strip photo_clean.jpg
```

### Sample Output

```
============================================================
File: vacation.jpg
============================================================
  Format:     JPEG
  Dimensions: 4032x3024
  Size:       3,245,112 bytes

  EXIF fields:
    Make: Apple
    Model: iPhone 13
    DateTimeOriginal: 2026:06:02 14:31:07
    FNumber: 1.6
    ISOSpeedRatings: 64

  [!] GPS LOCATION FOUND:
      Latitude:  13.082680
      Longitude: 80.270718
      Map:       https://www.google.com/maps?q=13.082680,80.270718
      This image contains embedded GPS coordinates.
```

## How It Works

1. Opens the image with Pillow and reads its raw EXIF block via
   `Image._getexif()`.
2. Maps numeric EXIF tag IDs to human-readable names using Pillow's
   `TAGS` and `GPSTAGS` dictionaries.
3. Converts GPS coordinates from the EXIF (degrees, minutes, seconds)
   format into decimal degrees for easy mapping.
4. In `--strip` mode, rebuilds the image pixel-by-pixel into a new file
   with no metadata block at all — a safe way to "clean" a photo before
   posting it online.

## Why This Matters (Security Angle)

Photos routinely leak more than people realize: exact GPS coordinates of
where a photo was taken, the device used, and precise timestamps. This is
a well-known OSINT technique — investigators (and attackers) can use EXIF
data from social media photos to geolocate people, verify claims, or
build a timeline of someone's movements. This tool demonstrates both the
offensive side (extraction) and the defensive side (stripping) of that
same issue.

## Possible Extensions

- Support additional formats (RAW, HEIC)
- Add a `--map` flag that opens the coordinates directly in a browser
- Generate a CSV/PDF summary report for a batch of images
- Integrate reverse-geocoding to show a human-readable address
