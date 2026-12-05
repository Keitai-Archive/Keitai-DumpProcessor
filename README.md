# Keitai-DumpProcessor
Extracts and Process Keitai Dumps in whole
Recursive sorter for Keitai assets with:
- Automatic discovery and conversion of raw Java app stores using KeitaiTools
- Header detection for extensionless movies, images, Flash, and saved web/mail assets
- Sony/Symbian MBM images exported as PNG
- .img header extraction: legacy JPEG payloads at 0x80 and NEC payloads at
  0xBC, detected by JPEG magic. NEC titles start at 0x1F; legacy titles at 0x30.
- .mht / .dmt extraction:
  * Standard MHTML (multipart/related)
  * Fallback for HTTP-capture style files (concatenated HTTP/1.x responses)

Categories:
- appli        = .jar, .jam, .sp, .scr, .jad, .rms, .sdf
- emoji        = .gif exactly 20x20 px
- gifs         = .gif (non-emoji)
- kisekae      = .ucp, .ucm, .vui
- charaden     = .afd
- machichara   = .cfd, .mmd
- flash        = .swf
- book files   = .zbf
- html         = .html, .htm
- jpgs         = .jpg, .jpeg and supported .img JPEGs without camera evidence
- camera photos= images (including extracted .img JPEGs) with an EXIF camera
  Model, or width>640 or height>480.
- png          = .png
- bmp          = .bmp
- midi         = .mid
- melodies     = .mld, .mel, .dwn
- toruca       = .trc
- videos       = .3gp, .3g2, .mp4, .m4a, .mp2
- audio        = .amr, .awb
- system icons = .mbm
- PDF		  = .pdf

Usage:
  python Keitai_DumpProcessor.py /path/to/input /path/to/output
  python Keitai_DumpProcessor.py --p "SH-10C" --no-flatten /in /out

Output is flattened by default. Use `--no-flatten` to keep the original subfolders.

## Setup (Windows PowerShell)

Requires Python 3.10+. From the repository root:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

## KeitaiTools and MLD setup

1. Download [KeitaiTools](https://github.com/memory-hunter/keitai-tools) and
   [mld-tools](https://github.com/kagekiyo7/mld-tools). On each GitHub page, choose
   **Code → Download ZIP**. Extract each ZIP to a folder outside DumpProcessor.

2. From the DumpProcessor repository folder, run:

   ```powershell
   .\.venv\Scripts\python.exe -m pip install construct scsu
   .\.venv\Scripts\python.exe .\Keitai-DumpProcessor\Keitai_DumpProcessor.py --configure-tools
   ```

3. When prompted, choose **Provide an existing installation folder**. For
   KeitaiTools, enter the folder containing `kttools.py`. For MLD, enter the
   folder containing `extract_mld.py`.

DumpProcessor remembers both folders. To update a tool, update its files in
the same folder.
