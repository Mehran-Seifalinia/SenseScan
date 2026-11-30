#!/usr/bin/env python3
"""Sensitive data scanner for source files, text files, PDFs and image metadata."""

from argparse import ArgumentParser, ArgumentTypeError, Namespace
from base64 import b64decode
from bisect import bisect_right
from dataclasses import dataclass, field
from datetime import datetime, timezone
from hashlib import sha256
from html import escape as html_escape
from ipaddress import ip_address
from json import dumps as json_dumps
from os import environ as os_environ, getcwd as os_getcwd, walk as os_walk
from pathlib import Path
from re import (
    IGNORECASE as re_IGNORECASE,
    MULTILINE as re_MULTILINE,
    Match as re_Match,
    Pattern as re_Pattern,
    compile as re_compile,
    escape as re_escape,
)
from sys import (
    argv as sys_argv,
    exit as sys_exit,
    platform as sys_platform,
    stderr as sys_stderr,
    stdout as sys_stdout,
    version_info as sys_version_info,
)
from textwrap import wrap as text_wrap
from time import perf_counter as time_perf_counter
from traceback import format_exc as traceback_format_exc
from typing import Any, Callable
from zipfile import ZipFile

# Optional dependencies: the tool still runs without them and warns once.
try:
    from pypdf import PdfReader as _PdfReader
    _HAS_PYPDF = True
except ImportError:
    _PdfReader = None
    _HAS_PYPDF = False

try:
    from PIL import ExifTags as _PILExifTags, Image as _PILImage
    _HAS_PIL = True
except ImportError:
    _PILExifTags = None
    _PILImage = None
    _HAS_PIL = False

# ExifTags.IFD was introduced in Pillow 9.4.0. Older versions only expose
# the numeric tags (Exif = 0x8769, GPSInfo = 0x8825). Fall back to the
# numbers so extraction keeps working on older Pillow.
if _PILExifTags is not None and hasattr(_PILExifTags, "IFD"):
    _EXIF_IFD = _PILExifTags.IFD.Exif
    _GPS_INFO_IFD = _PILExifTags.IFD.GPSInfo
else:
    _EXIF_IFD = 0x8769
    _GPS_INFO_IFD = 0x8825

try:
    from colorama import init as _colorama_init
    _HAS_COLORAMA = True
except ImportError:
    _colorama_init = None
    _HAS_COLORAMA = False

try:
    from ctypes import byref as _byref, c_ulong as _c_ulong, windll as _windll
    _HAS_WINDLL = True
except (ImportError, AttributeError):
    _byref = None
    _c_ulong = None
    _windll = None
    _HAS_WINDLL = False


TOOL_VERSION = "2.2.0"

EXIT_SUCCESS = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2
EXIT_NO_FILES = 3
EXIT_INTERRUPTED = 130


# Build output folders (dist, build, ...) are intentionally NOT excluded:
# bundled JS is exactly where leaked secrets usually end up.

DEFAULT_EXCLUDES = frozenset({

    # ── Version control ──
    ".git",
    ".svn",
    ".hg",
    ".bzr",
    ".fossil-settings",

    # ── JavaScript / Node.js dependencies ──
    "node_modules",
    "bower_components",
    ".yarn",
    ".pnp",
    ".pnpm-store",

    # ── Python environments and caches ──
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".hypothesis",
    ".tox",
    ".nox",
    ".pytype",
    ".pyre",
    ".pants.d",
    ".dmypy.json",

    # ── IDE and editor metadata ──
    ".idea",
    ".vscode",
    ".vs",
    ".fleet",
    ".zed",
    ".history",
    ".project",
    ".settings",

    # ── Generic caches and temporary data ──
    ".cache",
    "cache",
    "caches",
    "tmp",
    "temp",
    ".tmp",
    ".temp",

    # ── Java / JVM / Gradle / Maven ──
    ".gradle",
    ".mvn",
    ".metadata",
    ".classpath",
    ".factorypath",

    # ── Frontend tooling caches ──
    ".parcel-cache",
    ".turbo",
    ".next_cache",
    ".vite",
    ".svelte-kit",
    ".angular",
    ".nuxt",
    ".output-cache",
    ".webpack",
    ".rollup.cache",
    ".eslintcache",

    # ── Testing and coverage ──
    "coverage",
    ".nyc_output",
    "test-results",
    "playwright-report",
    ".jest",
    ".vitest",

    # ── PHP / Composer ──
    ".phpunit.cache",
    ".php-cs-fixer.cache",
    ".phpstan",
    ".phpactor",
    ".phpstorm.meta.php",

    # ── Ruby ──
    ".bundle",
    ".yardoc",
    ".rspec_status",

    # ── Go ──
    ".gocache",

    # ── Miscellaneous tool caches ──
    ".serverless",
    ".docusaurus",
    ".expo",
    ".gradle-cache",
    ".bower-cache",
})


TEXT_EXTENSIONS = frozenset({
    # JavaScript / TypeScript / frontend
    ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs",
    ".vue", ".svelte", ".astro", ".mdx",

    # Python
    ".py", ".pyi", ".pyx", ".pxd", ".pxi", ".ipynb",

    # JVM / .NET / compiled languages
    ".java", ".kt", ".kts", ".scala", ".sc", ".groovy",
    ".gvy", ".gradle", ".cs", ".fs", ".fsi", ".fsx",
    ".vb", ".swift", ".m", ".mm",

    # Systems / native / embedded
    ".c", ".h", ".cpp", ".hpp", ".cc", ".hh", ".cxx", ".hxx",
    ".rs", ".go", ".zig", ".nim", ".d", ".asm", ".s",

    # Other programming languages
    ".rb", ".php", ".phtml", ".lua", ".pl", ".pm",
    ".r", ".jl", ".ex", ".exs", ".erl", ".hrl",
    ".hs", ".lhs", ".clj", ".cljs", ".cljc", ".edn",
    ".dart", ".elm", ".sol", ".vy", ".move",

    # Shell / scripting
    ".sh", ".bash", ".zsh", ".fish",
    ".ps1", ".psm1", ".psd1", ".bat", ".cmd",
    ".vbs", ".wsf",

    # Web / styles / templates
    ".html", ".htm", ".xhtml", ".css", ".scss",
    ".sass", ".less", ".styl",
    ".ejs", ".hbs", ".handlebars", ".mustache",
    ".twig", ".pug", ".jade", ".liquid",
    ".j2", ".jinja", ".jinja2", ".erb",
    ".haml", ".slim", ".tpl", ".ftl", ".vm",

    # Data / serialization
    ".json", ".jsonc", ".json5", ".jsonl", ".ndjson",
    ".yaml", ".yml", ".toml", ".xml", ".svg",
    ".csv", ".tsv", ".ndjson", ".hjson",
    ".plist", ".properties",

    # API / schema / query languages
    ".graphql", ".gql", ".proto", ".thrift",
    ".avsc", ".avdl", ".wsdl", ".xsd",
    ".sql", ".psql", ".pgsql", ".prisma", ".dbml",

    # Infrastructure / DevOps / configuration
    ".tf", ".tfvars", ".hcl", ".nomad", ".cue",
    ".nix", ".pp", ".dockerfile", ".containerfile",
    ".ini", ".cfg", ".conf", ".config", ".cnf",
    ".service", ".socket", ".timer", ".target",
    ".mount", ".automount", ".path", ".rules",
    ".gradle", ".properties",

    # Documentation / text / logs
    ".md", ".markdown", ".mdown", ".rst", ".adoc",
    ".asciidoc", ".txt", ".text", ".log",
    ".out", ".err", ".trace",

    # Build / package / dependency files
    ".lock", ".sum", ".mod", ".work",
    ".cmake", ".mk", ".mak", ".makefile",
    ".bazel", ".bzl", ".buck",

    # Certificates / keys (text-based formats)
    ".pem", ".pub", ".key", ".asc",

    # Git / editor / environment files
    ".env", ".gitignore", ".gitattributes",
    ".gitmodules", ".gitconfig", ".editorconfig",
    ".dockerignore", ".npmrc", ".yarnrc",
    ".pypirc", ".npmignore", ".browserslistrc",
    ".htaccess", ".htpasswd", ".netrc",
    ".npmrc", ".yarnrc.yml",
})

# Compressed containers and package archives are skipped silently.
ARCHIVE_EXTENSIONS = frozenset({
    # ZIP-based archives
    ".zip", ".zipx", ".jar", ".war", ".ear",
    ".apk", ".aab", ".ipa", ".whl", ".egg",
    ".epub", ".docx", ".xlsx", ".pptx",

    # TAR and compressed TAR archives
    ".tar", ".tar.gz", ".tgz",
    ".tar.bz2", ".tbz", ".tbz2",
    ".tar.xz", ".txz",
    ".tar.zst", ".tzst",
    ".tar.lz", ".tar.lzma",

    # Standalone compression formats
    ".gz", ".bz2", ".xz", ".lz", ".lzma",
    ".zst", ".br", ".lzo", ".lz4",
    ".Z",

    # Other archive formats
    ".7z", ".rar", ".cab",
    ".arj", ".ace", ".alz",
    ".arc", ".ark", ".lha", ".lzh",
    ".zoo", ".pak", ".cpio",
    ".iso", ".img",

    # Package / distribution archives
    ".deb", ".rpm", ".dmg",
    ".pkg", ".msi", ".msp",
    ".crx", ".xpi", ".vsix",
    ".nupkg", ".snupkg",

    # Container / virtual disk formats
    ".vhd", ".vhdx", ".vmdk", ".qcow2",
})

# Images are never content-scanned (no OCR); only their metadata is inspected.
IMAGE_EXTENSIONS = frozenset({
    # JPEG
    ".jpg", ".jpeg", ".jpe", ".jfif",

    # PNG
    ".png", ".apng",

    # GIF
    ".gif",

    # BMP
    ".bmp", ".dib",

    # WebP
    ".webp",

    # TIFF
    ".tif", ".tiff",

    # HEIF / HEIC
    ".heic", ".heif", ".heics", ".heifs",

    # Icons
    ".ico", ".cur",

    # Modern image formats
    ".avif", ".avifs",
    ".jxl",
    ".jp2", ".j2k", ".jpf", ".jpx", ".jpm", ".mj2",

    # Camera RAW formats
    ".raw", ".dng", ".cr2", ".cr3", ".nef",
    ".nrw", ".arw", ".srf", ".sr2",
    ".orf", ".rw2", ".raf", ".pef", ".ptx",
    ".3fr", ".fff", ".iiq", ".k25", ".kdc",
    ".mos", ".mrw", ".rwl", ".x3f",

    # Other image formats
    ".psd", ".xcf",
    ".exr", ".hdr",
    ".tga", ".icb", ".vda", ".vst",
    ".pcx", ".pbm", ".pgm", ".ppm", ".pnm",
    ".pam", ".sgi", ".rgb", ".rgba",
    ".dds", ".ktx", ".ktx2",
    ".jng", ".mng",
    ".fits", ".fit", ".fts",
})
IMAGE_MAGIC = (
    b"\x89PNG",           # PNG
    b"\xff\xd8\xff",      # JPEG
    b"GIF8",              # GIF87a / GIF89a
    b"II*\x00",           # TIFF little-endian
    b"MM\x00*",            # TIFF big-endian
    b"\x00\x00\x01\x00",  # ICO
    b"\x00\x00\x02\x00",  # CUR

    b"BM",                # BMP
    b"8BPS",              # Adobe Photoshop PSD
    b"qoif",              # QOI
    b"\x00\x00\x00\x0cjP  ",  # JPEG 2000 JP2
    b"\xff\x4f\xff\x51",  # JPEG 2000 codestream
    b"\x76\x2f\x31\x01",  # OpenEXR
    b"FORM",              # IFF-based image formats
)

_WEBP_RIFF = b"RIFF"
_WEBP_BRAND = b"WEBP"
_HEIF_BOX = b"ftyp"
_HEIF_BRANDS = frozenset({
    # HEIC / HEIF
    b"heic", b"heix", b"hevc", b"hevx",
    b"heim", b"heis", b"hevm", b"hevs",
    b"mif1", b"msf1",

    # AVIF
    b"avif", b"avis",
})

_BMP_DIB_SIZES = frozenset({
    12, 16, 40, 52, 56, 64, 108, 124,
})


def _is_bmp(head: bytes) -> bool:
    # A bare "BM" prefix would false-positive on text files such as
    # "BMW ..." — require a valid DIB header size at offset 14.
    if len(head) < 18 or head[:2] != b"BM":
        return False
    return int.from_bytes(head[14:18], "little") in _BMP_DIB_SIZES

PDF_EXTENSIONS = frozenset({".pdf"})
OFFICE_EXTENSIONS = frozenset({
    # Microsoft Office - Modern formats
    ".docx",
    ".xlsx",
    ".pptx",

    # Microsoft Office - Legacy formats
    ".doc",
    ".xls",
    ".ppt",

    # OpenDocument formats
    ".odt",
    ".ods",
    ".odp",

    # Other document formats
    ".rtf",
})

CATEGORY_ORDER = (
    "credentials", "tokens", "private_keys", "database",
    "usernames", "emails", "phone_numbers", "ips",
    "urls", "files", "paths_internal", "paths_system",
    "api_endpoints_complete", "api_endpoints_partial",
    "errors", "technology", "infrastructure",
    "env_vars", "storage", "metadata", "other",
)
ALL_CATEGORIES = frozenset(CATEGORY_ORDER)
HIGH_SEVERITY = frozenset({"credentials", "tokens", "private_keys", "database"})

# Match printable Unicode: exclude C0/C1 control chars, include tabs
PRINTABLE_RE = re_compile(rb"[^\x00-\x1f\x7f-\x9f]{6,}")
MAX_OFFICE_ENTRY = 64 * 1024 * 1024
MAX_OFFICE_TOTAL = 256 * 1024 * 1024
DEFAULT_MAX_SIZE = 50 * 1024 ** 2  # 50 MB


# Metadata keys (canonical lowercase alphanumeric) reported as findings.
# Covers EXIF, IPTC, XMP, PDF, Office and common application/system metadata.
SENSITIVE_META_KEYS = frozenset({
    # General identity and ownership
    "author", "creator", "producer", "subject", "keywords",
    "artist", "copyright", "owner", "ownername", "ownerid",
    "username", "userid", "fullname", "firstname", "lastname",
    "displayname", "nickname", "email", "contact", "contactinfo",

    # Document and content information
    "title", "description", "imagedescription", "documentname",
    "documenttitle", "objectname", "headline", "caption",
    "captionabstract", "comment", "usercomment", "instructions",
    "specialinstructions", "source", "credit", "byline",
    "bylinetitle", "writereditor", "jobid", "identifier",
    "originaltransmissionreference", "category", "contentstatus",
    "language", "rights", "usageterms", "license",

    # EXIF - Camera and image information
    "make", "model", "cameramodel", "cameramake",
    "cameraownername", "cameraowner", "bodyserialnumber",
    "internalserialnumber", "serialnumber", "lensserialnumber",
    "lensmodel", "lensmake", "lensid", "lensinfo",
    "imageuniqueid", "imageid", "imageidentifier",
    "photographicimageserialnumber", "ownername",
    "exifserialnumber", "photographer", "software",
    "datetime", "datetimeoriginal", "datetimedigitized",
    "datetimedigitised", "offsettime", "offsettimeoriginal",
    "offsettimedigitized", "subsectime", "subsectimeoriginal",
    "subsectimedigitized", "flashpixversion",

    # EXIF - Windows XP metadata
    "xpauthor", "xpcomment", "xpkeywords",
    "xpsubject", "xptitle",

    # IPTC - Editorial and location information
    "city", "sublocation", "province", "provincestate",
    "country", "countryname", "countrycode",
    "location", "locationcreated", "locationshown",
    "datecreated", "timecreated", "digitalcreationdate",
    "digitalcreationtime", "dateexpired", "datevalidated",
    "urgency", "destination", "editstatus",
    "releaseDate", "releaseTime",

    # XMP - Document identity and history
    "xmp", "xmpmetadata", "xmpcreator", "creatortool",
    "metadata", "metadatadate", "createdate", "modifydate",
    "modifieddate", "creationdate", "moddate",
    "originaldocumentid", "documentid", "instanceid",
    "renditionclass", "versionid", "derivedfrom",
    "managedfrom", "history", "historysoftwareagent",
    "historyaction", "historyinstanceid",
    "historywhen", "historyparameters",
    "label", "nickname", "identifier",

    # PDF metadata
    "pdfversion", "trapped", "creationdate", "moddate",
    "lastmodifiedby", "lastprinted", "producer",
    "creator", "author", "company", "manager",

    # Microsoft Office and OpenDocument properties
    "application", "appname", "applicationname",
    "appversion", "template", "revision",
    "totaleditingtime", "lastsavedby",
    "lastprintedby", "revisedby", "editor",
    "reviewer", "manager", "company",
    "initialcreator", "initialcreatorname",
    "generator", "documentstatistics",

    # System and device identification
    "hostcomputer", "hostname", "computername",
    "machinename", "deviceid", "deviceidentifier",
    "machineid", "systemid", "systemname",
    "workstation", "domain", "networkname",

    # Additional file timestamps
    "created", "modified", "creationtime",
    "modificationtime", "filecreatedate",
    "filemodifydate", "datecreated", "datemodified",

    # GPS - Common EXIF GPS fields
    "gpslatitude", "gpslatituderef",
    "gpslongitude", "gpslongituderef",
    "gpsaltitude", "gpsaltituderef",
    "gpsdatestamp", "gpstimestamp",
    "gpsspeed", "gpsspeedref",
    "gpstrack", "gpstrackref",
    "gpsimage direction", "gpsimgdirection",
    "gpsimgdirectionref", "gpsdestlatitude",
    "gpsdestlatituderef", "gpsdestlongitude",
    "gpsdestlongituderef", "gpsdestbearing",
    "gpsdestbearingref", "gpsdestdistance",
    "gpsdestdistanceref", "gpsprocessingmethod",
    "gpsareainformation", "gpsmapdatum",
    "gpsmeasuremode", "gpsstatus",
    "gpsdifferential", "gpshpositioningerror",
})



# Domains commonly found in JavaScript bundles, third-party libraries,
# documentation, license notices, standards and attribution links.
#
# Matching also excludes all subdomains of each listed domain.

NOISE_URL_HOSTS = frozenset({

    # ── Standards, namespaces and specifications ──
    "w3.org",
    "whatwg.org",
    "xml.org",
    "xmlns.com",
    "schemas.xmlsoap.org",
    "json-schema.org",
    "schema.org",
    "purl.org",
    "iana.org",
    "ietf.org",
    "rfc-editor.org",
    "ecma-international.org",
    "unicode.org",
    "iso.org",
    "opengis.net",
    "ogc.org",
    "loc.gov",

    # ── Documentation and educational resources ──
    "wikipedia.org",
    "wikimedia.org",
    "wiktionary.org",
    "wikibooks.org",
    "wikiwand.com",
    "mdn.dev",
    "mozilla.org",
    "developer.mozilla.org",
    "w3schools.com",
    "geeksforgeeks.org",
    "tutorialspoint.com",
    "freecodecamp.org",
    "dev.to",
    "css-tricks.com",
    "smashingmagazine.com",
    "stackoverflow.com",
    "stackexchange.com",
    "superuser.com",
    "serverfault.com",
    "medium.com",
    "hashnode.dev",
    "readthedocs.io",
    "gitbook.io",
    "readme.io",
    "docusaurus.io",

    # ── Microsoft and related documentation ──
    "microsoft.com",
    "microsoftonline.com",
    "windows.com",
    "windows.net",
    "office.com",
    "office.net",
    "asp.net",
    "dotnet.microsoft.com",
    "learn.microsoft.com",
    "visualstudio.com",
    "visualstudio.microsoft.com",
    "aka.ms",
    "technet.microsoft.com",

    # ── Open-source licenses and legal notices ──
    "opensource.org",
    "mit-license.org",
    "choosealicense.com",
    "spdx.org",
    "gnu.org",
    "apache.org",
    "apache.com",
    "fsf.org",
    "creativecommons.org",
    "unlicense.org",
    "opensource.guide",
    "licensezero.com",
    "fair.io",

    # ── JavaScript libraries and frontend frameworks ──
    "jquery.com",
    "jquery.org",
    "getbootstrap.com",
    "bootstrap.com",
    "popper.js.org",
    "highcharts.com",
    "react.dev",
    "reactjs.org",
    "vuejs.org",
    "angular.dev",
    "angular.io",
    "svelte.dev",
    "emberjs.com",
    "backbonejs.org",
    "knockoutjs.com",
    "meteor.com",
    "nextjs.org",
    "nuxt.com",
    "nuxtjs.org",
    "gatsbyjs.com",
    "astro.build",
    "alpinejs.dev",
    "htmx.org",
    "lit.dev",
    "preactjs.com",
    "solidjs.com",
    "qwik.dev",
    "remix.run",
    "mithril.js.org",
    "infernojs.org",
    "dojo.io",

    # ── UI libraries, CSS and styling frameworks ──
    "tailwindcss.com",
    "bulma.io",
    "foundation.zurb.com",
    "get.foundation",
    "materializecss.com",
    "mui.com",
    "material-ui.com",
    "ant.design",
    "chakra-ui.com",
    "mantine.dev",
    "radix-ui.com",
    "ui.shadcn.com",
    "semantic-ui.com",
    "semantic-ui.org",
    "uikit.com",
    "getuikit.com",
    "twind.dev",
    "styled-components.com",
    "emotion.sh",
    "sass-lang.com",
    "lesscss.org",
    "lesscss.de",
    "postcss.org",
    "autoprefixer.github.io",
    "animate.style",

    # ── JavaScript utilities and popular packages ──
    "lodash.com",
    "underscorejs.org",
    "momentjs.com",
    "day.js.org",
    "date-fns.org",
    "luxon.dev",
    "axios-http.com",
    "axios.js.org",
    "bluebirdjs.com",
    "ramdajs.com",
    "immutable-js.com",
    "immerjs.github.io",
    "rxjs.dev",
    "rxjs.dev",
    "core-js.io",
    "babeljs.io",
    "typescriptlang.org",
    "flow.org",
    "prettier.io",
    "eslint.org",
    "standardjs.com",
    "jshint.com",
    "jsdoc.app",

    # ── Charts, visualization and graphics ──
    "chartjs.org",
    "d3js.org",
    "echarts.apache.org",
    "apexcharts.com",
    "plotly.com",
    "vega.github.io",
    "nivo.rocks",
    "recharts.org",
    "highcharts.com",
    "amcharts.com",
    "anychart.com",
    "fusioncharts.com",
    "threejs.org",
    "babylonjs.com",
    "pixijs.com",
    "phaser.io",
    "konvajs.org",
    "fabricjs.com",
    "paperjs.org",
    "p5js.org",
    "processing.org",
    "raphaeljs.com",
    "chartist.dev",
    "chartist-js.org",

    # ── Maps and geographical libraries ──
    "leafletjs.com",
    "openlayers.org",
    "mapbox.com",
    "maplibre.org",
    "openstreetmap.org",
    "carto.com",
    "here.com",
    "tomtom.com",
    "arcgis.com",
    "esri.com",
    "googlemaps.github.io",

    # ── Editors, parsers and media libraries ──
    "ckeditor.com",
    "tinymce.com",
    "quilljs.com",
    "tiptap.dev",
    "prosemirror.net",
    "codemirror.net",
    "microsoft.github.io",
    "monaco-editor.dev",
    "highlightjs.org",
    "prismjs.com",
    "marked.js.org",
    "showdownjs.com",
    "mathjax.org",
    "katex.org",
    "pdfjs.express",
    "mozilla.github.io",
    "videojs.com",
    "plyr.io",
    "hlsjs.video-dev.org",
    "dashif.org",
    "shaka-player-demo.appspot.com",

    # ── Testing and development tools ──
    "jestjs.io",
    "vitest.dev",
    "mochajs.org",
    "jasmine.github.io",
    "karma-runner.github.io",
    "cypress.io",
    "playwright.dev",
    "selenium.dev",
    "webdriver.io",
    "puppeteer.dev",
    "testing-library.com",
    "storybook.js.org",
    "chromatic.com",
    "vite.dev",
    "webpack.js.org",
    "rollupjs.org",
    "esbuild.github.io",
    "parceljs.org",
    "gulpjs.com",
    "gruntjs.com",
    "yeoman.io",

    # ── CDN and package delivery services ──
    "cdnjs.com",
    "cdnjs.cloudflare.com",
    "jsdelivr.net",
    "unpkg.com",
    "esm.sh",
    "skypack.dev",
    "jspm.io",
    "bundle.run",
    "rawgit.com",
    "raw.githack.com",
    "code.jquery.com",
    "ajax.googleapis.com",
    "fonts.googleapis.com",
    "fonts.gstatic.com",
    "use.fontawesome.com",
    "kit.fontawesome.com",
    "stackpath.bootstrapcdn.com",
    "maxcdn.bootstrapcdn.com",
    "cdn.jsdelivr.net",

    # ── Font and icon libraries ──
    "fontawesome.com",
    "fontawesome.io",
    "fontsquirrel.com",
    "fonts.com",
    "fonts.net",
    "googlefonts.github.io",
    "materialdesignicons.com",
    "icons8.com",
    "iconify.design",
    "feathericons.com",
    "lucide.dev",
    "heroicons.com",
    "simpleicons.org",

    # ── Vendors and third-party libraries ──
    "engelschall.com",
    "adobe.com",
    "ns.adobe.com",
    "autodesk.com",
    "oracle.com",
    "ibm.com",
    "sap.com",
    "salesforce.com",
    "atlassian.com",
    "jetbrains.com",
    "github.io",
    "gitlab.io",
    "bitbucket.io",

    # ── Browser compatibility and web standards ──
    "caniuse.com",
    "web.dev",
    "webplatform.org",
    "chromium.org",
    "developer.chrome.com",
    "webkit.org",
    "whatwg.github.io",
    "tc39.es",

    # ── Generic attribution and project websites ──
    "github.com",
    "gitlab.com",
    "bitbucket.org",
    "npmjs.com",
    "npmjs.org",
    "yarnpkg.com",
    "pnpm.io",
    "bower.io",
    "component.io",
    "opencollective.com",
    "tidelift.com",
    "snyk.io",
    "libraries.io",
})



# File extensions that should not be accepted as email TLDs.
# Deliberately excludes legitimate public TLDs such as .dev, .app,
# .ai, .cloud, .tech, .art and .online.

NON_EMAIL_TLDS = frozenset({

    # Images
    "png", "jpg", "jpeg", "gif", "svg", "webp",
    "bmp", "tif", "tiff", "ico", "icns", "avif",
    "apng", "heic", "heif", "raw", "psd", "eps",

    # Stylesheets and frontend assets
    "css", "scss", "sass", "less", "styl",
    "map", "min", "bundle",

    # JavaScript and TypeScript
    "js", "mjs", "cjs", "jsx", "tsx", "ts",
    "coffee", "wasm",

    # Web and markup
    "html", "htm", "xhtml", "xml", "xsl",
    "xslt", "dtd", "json", "jsonld",
    "yaml", "yml", "toml",

    # Fonts
    "woff", "woff2", "ttf", "otf", "eot",

    # Audio and video
    "mp3", "wav", "ogg", "oga", "flac",
    "aac", "m4a", "opus", "mp4", "webm",
    "avi", "mov", "mkv", "mpeg", "mpg",
    "m4v", "3gp", "ts",

    # Documents
    "pdf", "doc", "docx", "xls", "xlsx",
    "ppt", "pptx", "odt", "ods", "odp",
    "rtf", "txt", "md", "csv",

    # Archives and compressed files
    "gz", "gzip", "bz2", "xz", "7z",
    "rar", "tar", "tgz", "zst",

    # Executables and binary files
    "exe", "dll", "so", "dylib", "bin",
    "dat", "class", "jar", "war", "pyc",

    # Configuration and development files
    "env", "ini", "cfg", "conf",
    "properties", "lock", "log",
    "sql", "sh", "bat", "ps1",
})



USERNAME_NOISE = frozenset({
    # Generic identifiers
    "any",
    "unknown",
    "user",
    "users",
    "self",
    "this",
    "me",
    "someone",
    "somebody",
    "nobody",
    "anonymous",
    "undefined_user",

    # JavaScript / TypeScript keywords and values
    "void",
    "never",
    "object",
    "function",
    "return",
    "default",
    "typeof",
    "instanceof",
    "new",
    "delete",
    "null",
    "undefined",
    "true",
    "false",
    "nan",
    "infinity",

    # Generic data types
    "string",
    "number",
    "boolean",
    "symbol",
    "bigint",
    "array",
    "date",
    "regexp",
    "map",
    "set",
    "promise",
    "error",

    # Generic property names
    "id",
    "name",
    "value",
    "type",
    "key",
    "label",
    "title",
    "description",
    "property",
    "properties",
    "field",
    "fields",
    "data",
    "result",
    "response",
    "request",
    "parameter",
    "params",
    "options",
    "config",
    "configuration",
    "metadata",
    "prototype",
    "constructor",

    # Authentication-related generic terms
    "login",
    "logout",
    "account",
    "username",
    "user_name",
    "userid",
    "user_id",
    "email",
    "password",
    "token",
    "access_token",
    "refresh_token",
    "authorization",
    "authentication",

    # Placeholder and test values
    "test",
    "testing",
    "demo",
    "sample",
    "example",
    "placeholder",
    "dummy",
    "fake",
    "temp",
    "temporary",
    "guest",
    "changeme",
    "yourname",
    "your_name",
    "your_username",
    "your_user",
    "insert_username",
    "enter_username",
    "replace_me",
    "not_set",
    "notset",
    "unset",
    "none",
    "n/a",
    "na",
    "nil",
    "empty",
})



PLACEHOLDER_VALUES = frozenset({
    # Empty and null-like values
    "",
    "null",
    "none",
    "nil",
    "undefined",
    "true",
    "false",
    "nan",
    "inf",
    "infinity",
    "not_set",
    "notset",
    "unset",
    "not_provided",
    "not_available",
    "not_applicable",
    "n/a",
    "na",
    "n.a.",
    "empty",
    "missing",

    # Generic placeholders
    "placeholder",
    "insert_here",
    "insert_value",
    "enter_value",
    "replace_me",
    "replace_this",
    "replace_with_value",
    "fill_me",
    "fill_here",
    "put_here",
    "value_here",
    "secret_here",
    "key_here",
    "token_here",
    "password_here",
    "your_value",
    "your_secret",
    "your_password",
    "your_token",
    "your_key",
    "your_api_key",
    "your_secret_key",
    "your_access_token",
    "your_private_key",
    "your_client_secret",

    # Credential-specific placeholders
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "apikey",
    "api_key",
    "api-key",
    "secretkey",
    "secret_key",
    "secret-key",
    "access_token",
    "refresh_token",
    "auth_token",
    "bearer_token",
    "private_key",
    "client_secret",
    "client_id",
    "encryption_key",
    "signing_key",

    # Common placeholder variations
    "your_password_here",
    "your_api_key_here",
    "your_secret_here",
    "your_token_here",
    "your_key_here",
    "your_secret_key_here",
    "your_access_token_here",
    "your_private_key_here",
    "your_client_secret_here",
    "your-token-here",
    "your-secret-here",
    "your-key-here",
    "your-password-here",
    "your-api-key-here",
    "insert_password",
    "insert_token",
    "insert_secret",
    "insert_api_key",
    "enter_password",
    "enter_token",
    "enter_secret",
    "enter_api_key",

    # Testing and demonstration values
    "example",
    "sample",
    "dummy",
    "test",
    "testing",
    "fake",
    "mock",
    "demo",
    "prototype",
    "fixture",
    "test_value",
    "test_password",
    "test_token",
    "test_secret",
    "test_key",
    "example_password",
    "example_token",
    "example_secret",
    "example_key",
    "sample_password",
    "sample_token",
    "sample_secret",
    "sample_key",
    "dummy_password",
    "dummy_token",
    "dummy_secret",
    "dummy_key",
    "fake_password",
    "fake_token",
    "fake_secret",
    "fake_key",

    # TODO and development markers
    "todo",
    "fixme",
    "tbd",
    "xxx",
    "xxxx",
    "xxxxxx",
    "change_me",
    "changeme",
    "change-me",
    "change_this",
    "change-this",
    "replace_me",
    "replace-me",
    "replace_this",
    "replace-this",
    "not_configured",
    "not_implemented",
    "default_value",
    "default_password",
    "default_token",
    "default_secret",
    "default_key",

    # Redacted and masked values
    "redacted",
    "masked",
    "hidden",
    "removed",
    "censored",
    "obfuscated",
    "********",
    "******",
    "*****",
    "****",
    "***",
    "...",
    "???",
    "<redacted>",
    "<masked>",
    "<hidden>",
    "<removed>",
    "<password>",
    "<secret>",
    "<token>",
    "<key>",
    "<api-key>",
    "<api_key>",
    "<your-key>",
    "<your_key>",
    "<your-password>",
    "<your_secret>",
    "[redacted]",
    "[masked]",
    "[hidden]",
    "[password]",
    "[secret]",
    "[token]",
    "[api_key]",
    "[your_api_key]",

    # Programming language data types
    "string",
    "integer",
    "int",
    "boolean",
    "bool",
    "float",
    "double",
    "long",
    "short",
    "char",
    "byte",
    "bytes",
    "bytearray",
    "object",
    "array",
    "list",
    "tuple",
    "dict",
    "dictionary",
    "set",
    "frozenset",
    "number",
    "bigint",
    "symbol",
    "void",
    "unknown",
    "never",
    "any",
    "uuid",
    "optional",
    "union",
    "date",
    "datetime",
    "regexp",
    "function",
    "promise",

    # Environment and configuration placeholders
    "process.env",
    "import.meta.env",
    "os.environ",
    "environment_variable",
    "env_variable",
    "env_var",
    "your_env",
    "your_environment",
    "your_config",
    "your_configuration",
})



PLACEHOLDER_EMAILS = frozenset({
    # Existing placeholders
    "user@example.com",
    "example@example.com",
    "test@test.com",
    "email@example.com",
    "name@example.com",
    "you@example.com",
    "user@domain.com",
    "admin@example.com",
    "info@example.com",
    "noreply@example.com",
    "no-reply@example.com",
    "user@example.org",
    "user@example.net",
    "someone@example.com",
    "user@localhost",

    # Common example.com variations
    "test@example.com",
    "testing@example.com",
    "demo@example.com",
    "sample@example.com",
    "dummy@example.com",
    "fake@example.com",
    "foo@example.com",
    "bar@example.com",
    "john@example.com",
    "jane@example.com",
    "john.doe@example.com",
    "jane.doe@example.com",
    "first.last@example.com",
    "firstname.lastname@example.com",
    "contact@example.com",
    "support@example.com",
    "admin@example.org",
    "admin@example.net",
    "test@example.org",
    "test@example.net",
    "email@example.org",
    "email@example.net",
    "name@example.org",
    "name@example.net",
    "noreply@example.org",
    "noreply@example.net",
    "no-reply@example.org",
    "no-reply@example.net",

    # Common generic test addresses
    "test@test.org",
    "test@test.net",
    "demo@demo.com",
    "sample@sample.com",
    "user@test.com",
    "admin@test.com",
    "foo@bar.com",
    "foo@localhost",
    "test@localhost",
    "example@localhost",

    # Reserved example domains
    "user@example.edu",
    "admin@example.edu",
    "test@example.edu",
    "example@example.edu",
})



PLACEHOLDER_EMAIL_DOMAINS = frozenset({
    # Reserved example domains (RFC 2606 / RFC 6761)
    "example.com",
    "example.org",
    "example.net",
    "example.edu",
    "example.test",
    "example.invalid",

    # Test and development domains
    "test",
    "test.com",
    "test.org",
    "test.net",
    "test.local",
    "testing",
    "testing.local",
    "demo",
    "demo.com",
    "demo.local",
    "sample",
    "sample.com",
    "dummy",
    "dummy.com",

    # Generic placeholder domains
    "domain.com",
    "domain.org",
    "domain.net",
    "yourdomain.com",
    "your-domain.com",
    "example-domain.com",
    "placeholder.com",
    "placeholder.local",
    "fake.com",
    "fake.local",

    # Generic email placeholder domains
    "email.com",
    "email.org",
    "email.net",
    "mail.local",
    "mail.test",

    # Local and development environments
    "localhost",
    "local",
    "localdomain",
    "internal",
    "invalid",
    "dev.local",
    "test.local",
    "example.local",
    "localhost.localdomain",
})



class Colors:
    enabled: bool = True

    @classmethod
    def paint(cls, code: str, text: str) -> str:
        return f"\033[{code}m{text}\033[0m" if cls.enabled else text

    @classmethod
    def red(cls, t: str) -> str:
        return cls.paint("31", t)

    @classmethod
    def green(cls, t: str) -> str:
        return cls.paint("32", t)

    @classmethod
    def yellow(cls, t: str) -> str:
        return cls.paint("33", t)

    @classmethod
    def blue(cls, t: str) -> str:
        return cls.paint("34", t)

    @classmethod
    def cyan(cls, t: str) -> str:
        return cls.paint("36", t)

    @classmethod
    def dim(cls, t: str) -> str:
        return cls.paint("2", t)


def init_colors(no_color: bool = False) -> None:
    if no_color or os_environ.get("NO_COLOR"):
        Colors.enabled = False
        return
    if sys_platform == "win32":
        # Windows consoles need ANSI processing switched on explicitly.
        if _HAS_COLORAMA:
            try:
                _colorama_init()
                Colors.enabled = True
                return
            except Exception:
                pass
        if _HAS_WINDLL:
            try:
                handle = _windll.kernel32.GetStdHandle(-11)
                mode = _c_ulong()
                if _windll.kernel32.GetConsoleMode(handle, _byref(mode)):
                    _windll.kernel32.SetConsoleMode(handle, mode.value | 0x0004)
                    Colors.enabled = True
                    return
            except Exception:
                pass
        Colors.enabled = False
    else:
        try:
            Colors.enabled = bool(sys_stdout.isatty())
        except Exception:
            Colors.enabled = False


@dataclass(frozen=True, slots=True)
class PatternSpec:
    category: str
    type: str
    regex: re_Pattern[str]
    validator: Callable[[str], bool] | None = None
    capture_groups: tuple[int, ...] = (1,)
    # When set, the HTTP method found in this group is prefixed to the value.
    method_group: int = 0
    # Fallback method when method_group is set but did not match
    # (e.g. fetch() without an explicit method implies GET).
    default_method: str = ""


@dataclass(slots=True)
class Finding:
    category: str
    type: str
    value: str
    file: str
    line: int
    column: int
    preview: str = ""
    source: str = "content"


@dataclass(slots=True)
class FileResult:
    path: str
    size: int
    kind: str
    findings: list[Finding]
    errors: list[str]
    duration_ms: float
    patterns_checked: int
    skipped_reason: str | None = None


@dataclass(slots=True)
class ScanReport:
    base_path: str = ""
    started_at: str = ""
    duration_sec: float = 0.0
    scanned_files: int = 0
    skipped_files: int = 0
    findings: list[Finding] = field(default_factory=list)
    skipped_large: list[tuple[str, int]] = field(default_factory=list)
    duplicate_files: list[tuple[str, str]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    file_results: list[FileResult] = field(default_factory=list)
    excluded_categories: list[str] = field(default_factory=list)
    excluded_patterns: list[str] = field(default_factory=list)
    options: dict[str, Any] = field(default_factory=dict)


# ───────────────────────── validators ─────────────────────────


def is_valid_value(value: str, min_len: int = 3) -> bool:
    v = value.strip().strip("'\"`")

    if len(v) < min_len:
        return False

    low = v.casefold()

    if low in PLACEHOLDER_VALUES:
        return False

    # Environment variable and template references
    if low.startswith((
        "${",
        "{{",
        "<%",
        "process.env",
        "import.meta.env",
        "os.environ",
        "getenv(",
        "%(",
    )):
        return False

    if any(marker in v for marker in ("${", "{{", "<%")):
        return False

    # Generic placeholder prefixes
    if low.startswith((
        "your_",
        "your-",
        "example_",
        "example-",
        "sample_",
        "sample-",
        "dummy_",
        "dummy-",
        "test_",
        "test-",
        "fake_",
        "fake-",
        "placeholder_",
        "placeholder-",
        "insert_",
        "insert-",
        "enter_",
        "enter-",
        "replace_",
        "replace-",
    )):
        return False

    # Generic placeholder suffixes
    if low.endswith((
        "_here",
        "-here",
        "_placeholder",
        "-placeholder",
        "_example",
        "-example",
        "_sample",
        "-sample",
        "_dummy",
        "-dummy",
        "_test",
        "-test",
    )):
        return False

    # Repeated single-character values
    if len(set(v)) == 1:
        return False

    return True




# Identifier-like values are code references, not actual secrets.
CODE_REFERENCE_RE = re_compile(
    r"^(?:"
    # Property access: req.body.password, config.apiKey
    r"[A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)+"

    # CamelCase identifiers: userPassword, apiSecret
    r"|[a-z]+(?:[A-Z][a-z0-9]*)+"

    # Optional leading punctuation before property access
    r"|[.,]\s*[A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)+"

    # Bracket property access: req["password"], config['apiKey']
    r"|[A-Za-z_$][\w$]*\s*\[\s*['\"][A-Za-z_$][\w$]*['\"]\s*\]"

    # Optional chaining: user?.password, config?.apiKey
    r"|[A-Za-z_$][\w$]*(?:\s*\?\.\s*[A-Za-z_$][\w$]*)+"

    r")$"
)

_COMMENT_PREFIX_RE = re_compile(r"^[ \t]*(?:#|//|/\*)")
_COMMENT_FILTER_TYPES = frozenset({"password_unquoted", "username_unquoted"})

def looks_like_code(value: str) -> bool:
    return bool(CODE_REFERENCE_RE.match(value.strip().strip("'\"`")))


def is_valid_secret(value: str) -> bool:
    v = value.strip().strip("'\"`")
    if not is_valid_value(v):
        return False
    if any(c.isspace() for c in v):
        return False
    if v.startswith(("/", "./", "../", "http://", "https://")):
        return False
    return not looks_like_code(v)


def is_valid_plain_secret(value: str) -> bool:
    v = value.strip()
    if not is_valid_value(v):
        return False
    if v.startswith(("$", "@", "*", "!", "&")):
        return False
    return not looks_like_code(v)


def is_valid_env_secret(value: str) -> bool:
    v = value.strip()
    if not is_valid_value(v):
        return False
    if v.startswith(("$", "@", "*", "&")):
        return False
    return not looks_like_code(v)


def is_basic_auth(value: str) -> bool:
    # A real Basic header decodes to "user:password"; ordinary words do not.
    try:
        raw = b64decode(value + "=" * (-len(value) % 4), validate=True)
    except Exception:
        return False
    return b":" in raw


def is_valid_token(value: str) -> bool:
    v = value.strip().strip("'\"`")
    if not v or len(v) < 8:
        return False
    low = v.lower()
    if low.startswith(("your_", "your-")) or any(
        m in low for m in ("example", "sample", "placeholder", "dummy", "fake")
    ):
        return False
    alnum = [c for c in v if c.isalnum()]
    if not alnum:
        return False
    counts: dict[str, int] = {}
    for c in alnum:
        counts[c] = counts.get(c, 0) + 1
    return max(counts.values()) / len(alnum) <= 0.6


def is_valid_secret_token(value: str) -> bool:
    return is_valid_secret(value) and is_valid_token(value)


def is_valid_email(value: str) -> bool:
    v = value.strip().lower()
    if v in PLACEHOLDER_EMAILS:
        return False
    if "@" not in v or v.count("@") != 1:
        return False
    local, _, domain = v.partition("@")
    if not local or not domain or "." not in domain:
        return False
    for bad in PLACEHOLDER_EMAIL_DOMAINS:
        if domain == bad or domain.endswith("." + bad):
            return False
    if len(v) > 254 or len(local) > 64:
        return False
    if domain.startswith(".") or domain.endswith(".") or ".." in v:
        return False
    if any(c in v for c in " \t\r\n()[]{}<>,;:"):
        return False
    tld = domain.rsplit(".", 1)[-1]
    return len(tld) >= 2 and tld.isalpha() and tld not in NON_EMAIL_TLDS


def is_valid_username(value: str) -> bool:
    v = value.strip()
    if not is_valid_value(v, min_len=2):
        return False
    if v.isdigit():
        return False
    if any(c in v for c in " \t\r\n{}\"'`"):
        return False
    if v.upper() in ("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"):
        return False
    if v.startswith(("/", ".")) or v.lower() in USERNAME_NOISE:
        return False
    if v.casefold() in USERNAME_NOISE:
        return False
    return not looks_like_code(v)


def is_valid_plain_username(value: str) -> bool:
    return is_valid_username(value) and not looks_like_code(value)


def is_valid_url(value: str) -> bool:
    v = value.strip().rstrip(".,;:)]}'\"`")
    if not v.startswith(("http://", "https://")):
        return False
    if len(v) < 10 or len(v) > 2048:
        return False
    if any(c in v for c in " \t\r\n\"'<>"):
        return False
    rest = v.split("://", 1)[1]
    if not rest or rest.startswith("/"):
        return False
    authority = rest.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    host = authority.rsplit("@", 1)[-1].split(":")[0].lower()
    if not host or host.startswith(".") or host.endswith("."):
        return False
    return not any(host == n or host.endswith("." + n) for n in NOISE_URL_HOSTS)


def is_valid_ip(value: str) -> bool:
    v = value.strip()
    try:
        ip_address(v)
    except ValueError:
        return False
    # Only the IPv4 broadcast address is rejected. Loopback, unspecified,
    # private and IPv6 loopback addresses are kept: they frequently reveal
    # internal services, dev servers and misconfigured backends.
    return v != "255.255.255.255"



_SYSTEM_PREFIXES = (
    # Linux filesystem
    "/etc/",
    "/usr/",
    "/var/",
    "/home/",
    "/root/",
    "/opt/",
    "/tmp/",
    "/bin/",
    "/sbin/",
    "/lib/",
    "/lib64/",
    "/boot/",
    "/dev/",
    "/proc/",
    "/sys/",
    "/mnt/",
    "/media/",
    "/srv/",
    "/run/",
    "/snap/",
    "/lost+found/",
    "/selinux/",
    "/sysroot/",

    # Unix / BSD
    "/usr/local/",
    "/usr/X11R6/",
    "/usr/pkg/",
    "/usr/ports/",
    "/usr/src/",
    "/usr/obj/",
    "/var/tmp/",
    "/var/log/",
    "/var/run/",
    "/var/cache/",
    "/var/lib/",
    "/var/spool/",
    "/var/mail/",
    "/var/lock/",

    # macOS
    "/System/",
    "/Library/",
    "/Applications/",
    "/Users/",
    "/private/",
    "/Volumes/",
    "/Network/",
    "/cores/",
    "/dev/fd/",

    # Windows - drive paths
    "C:\\Windows\\",
    "C:\\Program Files\\",
    "C:\\Program Files (x86)\\",
    "C:\\ProgramData\\",
    "C:\\Users\\",
    "C:\\System Volume Information\\",
    "C:\\$Recycle.Bin\\",

    # Windows - environment-independent paths
    "\\Windows\\",
    "\\Program Files\\",
    "\\Program Files (x86)\\",
    "\\ProgramData\\",
    "\\System Volume Information\\",
    "\\$Recycle.Bin\\",

    # Windows - UNC paths
    "\\\\",
)


_API_LIKE_RE = re_compile(
    r"(?:^|/)"
    r"(?:"
    r"api"
    r"|apis"
    r"|rest"
    r"|graphql"
    r"|graphiql"
    r"|rpc"
    r"|jsonrpc"
    r"|soap"
    r"|odata"
    r"|v[0-9]+"
    r")"
    r"(?:/|$)",
    re_IGNORECASE,
)



_COMMON_FRONTEND_EXTS = (
    # JavaScript
    ".js",
    ".mjs",
    ".cjs",
    ".jsx",

    # TypeScript
    ".ts",
    ".tsx",
    ".mts",
    ".cts",

    # Frontend frameworks
    ".vue",
    ".svelte",
    ".astro",

    # Stylesheets
    ".css",
    ".scss",
    ".sass",
    ".less",
    ".styl",

    # HTML and templates
    ".html",
    ".htm",
    ".xhtml",

    # Source maps
    ".map",

    # Fonts
    ".woff",
    ".woff2",
    ".ttf",
    ".otf",
    ".eot",

    # Vector and icon assets
    ".svg",
    ".ico",

    # Raster images
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".avif",
    ".bmp",
    ".tif",
    ".tiff",

    # Media assets
    ".mp3",
    ".mp4",
    ".webm",
    ".ogg",
    ".wav",
    ".m4a",
    ".mov",

    # Other frontend assets
    ".wasm",
)



_COMMON_REL_DIRS = frozenset({
    # JavaScript package directories
    "node_modules",
    "bower_components",
    "jspm_packages",
    "web_modules",

    # Framework-specific directories
    "_framework",
    "_content",
    ".next",
    ".nuxt",
    ".output",
    ".angular",
    ".svelte-kit",
    ".astro",
    ".turbo",
    ".vercel",
    ".netlify",

    # Static and public assets
    "static",
    "public",
    "assets",
    "images",
    "img",
    "fonts",
    "media",
    "icons",

    # Build and distribution
    "dist",
    "build",
    "out",
    "output",
    "release",
    "coverage",

    # Source code organization
    "src",
    "source",
    "app",
    "components",
    "pages",
    "views",
    "layouts",
    "templates",
    "partials",
    "modules",
    "features",

    # Scripts and styles
    "scripts",
    "styles",
    "css",
    "js",
    "scss",
    "sass",

    # Libraries and dependencies
    "lib",
    "libs",
    "vendor",
    "vendors",
    "packages",
    "third_party",
    "third-party",
    "external",

    # Documentation and examples
    "docs",
    "documentation",
    "examples",
    "samples",
    "fixtures",
    "mocks",
    "test",
    "tests",
    "__tests__",
    "__mocks__",
})




def is_sensitive_relative_path(value: str) -> bool:
    """Filter common frontend imports while preserving information-leak paths."""
    v = value.strip()
    normalized = v.casefold().replace("\\", "/")

    # Parent-directory traversal may reveal filesystem layout.
    parts = normalized.split("/")

    if ".." in parts:
        return True

    # Generic frontend module/file imports are noise.
    if normalized.endswith(_COMMON_FRONTEND_EXTS):
        return False

    # Ignore paths containing common frontend directories.
    parts = [p for p in parts if p and p != "."]

    if any(p in _COMMON_REL_DIRS for p in parts):
        return False

    return True



def is_internal_route(value: str) -> bool:
    normalized = value.strip().replace("\\", "/")
    normalized_lower = normalized.casefold()

    system_prefixes = tuple(
        prefix.replace("\\", "/").casefold()
        for prefix in _SYSTEM_PREFIXES
    )

    return (
        not normalized_lower.startswith(system_prefixes)
        and not _API_LIKE_RE.search(normalized)
    )


def is_sensitive_env_name(name: str) -> bool:
    upper = name.upper()
    return any(kw in upper for kw in (
        # Credentials and authentication
        "PASSWORD", "PASSWD", "PASS_PHRASE", "SECRET",
        "CREDENTIAL", "AUTH", "PRIVATE",

        # Keys and tokens
        "API_KEY", "ACCESS_KEY", "SECRET_KEY", "SIGNING_KEY",
        "ENCRYPTION_KEY", "TOKEN", "BEARER", "JWT",

        # Database and infrastructure
        "DATABASE", "DB_", "MONGO", "REDIS", "MYSQL",
        "POSTGRES", "MARIADB", "ORACLE", "SQLSERVER",

        # Cloud providers
        "AWS", "AZURE", "GCP", "GOOGLE_CLOUD",
        "CLOUDINARY", "FIREBASE", "SUPABASE",

        # Email and messaging
        "SMTP", "MAIL", "SENDGRID", "MAILGUN",
        "POSTMARK", "TWILIO",

        # Payment services
        "STRIPE", "PAYPAL", "BRAINTREE", "ADYEN",

        # Source control and package registries
        "GITHUB", "GITLAB", "BITBUCKET",
        "NPM", "PYPI", "DOCKER",

        # Application security and sessions
        "SESSION", "COOKIE", "CSRF", "OAUTH",
        "CLIENT_SECRET", "CLIENT_ID",
    ))


# ───────────────────────── patterns ─────────────────────────

# Separator between a key and its value: optional closing quote of the key,
# then ":", ":=", "=", "==", "===", "!=" or "!==" (JSON, YAML, JS, comparisons).
_ASSIGN = r"""["'`]?\s*(?::=|:|=)\s*"""


_TECHS = (
    # Frontend frameworks
    "react", "react-dom", "preact", "vue", "vue-router", "nuxt",
    "angular", "svelte", "sveltekit", "solid-js", "alpinejs",
    "lit", "astro", "qwik", "ember", "backbone", "mithril",
    "marko", "stencil", "next", "nextjs", "remix", "gatsby",
    "gridsome", "redwoodjs", "analog",

    # UI frameworks and component libraries
    "jquery", "jquery-ui", "bootstrap", "tailwindcss",
    "bulma", "foundation", "semantic-ui", "fomantic-ui",
    "materialize", "material-ui", "mui", "chakra-ui",
    "ant-design", "antd", "mantine", "radix-ui",
    "shadcn", "primereact", "primevue", "vuetify",
    "quasar", "element-plus", "naive-ui", "headlessui",
    "daisyui", "flowbite", "uikit", "ionic", "framework7",
    "tamagui", "fluentui",

    # JavaScript libraries
    "lodash", "underscore", "ramda", "rxjs", "immer",
    "axios", "got", "superagent", "ky", "node-fetch",
    "whatwg-fetch", "jquery-validation", "moment", "dayjs",
    "date-fns", "luxon", "numeral", "decimal.js",
    "big.js", "uuid", "nanoid", "classnames",
    "clsx", "dompurify", "sanitize-html", "marked",
    "markdown-it", "showdown", "highlight.js",
    "prismjs", "monaco-editor", "codemirror",
    "quill", "tiptap", "ckeditor", "tinymce",
    "fullcalendar", "fabric", "konva", "interactjs",
    "sortablejs", "dragula", "gsap", "animejs",
    "three", "babylonjs", "d3", "chart.js",
    "highcharts", "echarts", "apexcharts", "recharts",
    "plotly.js", "vis-network", "leaflet", "mapbox-gl",
    "openlayers", "ol", "pixi.js", "phaser",

    # State management
    "redux", "redux-toolkit", "mobx", "zustand",
    "recoil", "jotai", "valtio", "pinia", "vuex",
    "nanostores", "effector", "xstate",

    # Build tools and bundlers
    "webpack", "vite", "rollup", "esbuild", "parcel",
    "turbopack", "rspack", "farm", "rolldown",
    "babel", "swc", "typescript", "gulp", "grunt",
    "browserify", "snowpack", "lerna", "nx",
    "turborepo", "rush", "tsup", "unbuild",

    # Testing and code quality
    "jest", "mocha", "chai", "jasmine", "vitest",
    "cypress", "playwright", "puppeteer", "webdriverio",
    "selenium", "testing-library", "sinon",
    "eslint", "prettier", "stylelint", "biome",
    "commitlint", "husky",

    # API and communication
    "graphql", "apollo", "urql", "relay",
    "trpc", "grpc", "protobuf", "socket.io",
    "sockjs", "ws", "pusher", "ably",
    "stomp", "mqtt", "amqp",

    # Backend frameworks and runtimes
    "node", "express", "koa", "fastify", "hapi",
    "nestjs", "adonisjs", "hono", "elysia",
    "feathers", "sails", "loopback", "strapi",
    "directus", "payload", "keystone",
    "meteor", "deno", "bun",
    "django", "flask", "fastapi", "starlette",
    "tornado", "sanic", "aiohttp", "pyramid",
    "bottle", "falcon", "litestar",
    "spring", "spring-boot", "hibernate",
    "quarkus", "micronaut", "vertx",
    "laravel", "symfony", "codeigniter",
    "cakephp", "yii", "slim", "lumen",
    "rails", "sinatra", "hanami",
    "aspnet", "aspnetcore", "dotnet",
    "wordpress", "drupal", "joomla",
    "magento", "prestashop", "opencart",

    # Databases and ORMs
    "mysql", "mysql2", "mariadb", "pg",
    "postgres", "postgresql", "mongodb",
    "mongoose", "redis", "ioredis", "sqlite",
    "sqlite3", "better-sqlite3", "sequelize",
    "typeorm", "prisma", "drizzle-orm",
    "knex", "objection", "mikro-orm",
    "bookshelf", "waterline", "dynamodb",
    "mongoose", "couchdb", "pouchdb",
    "cassandra", "neo4j", "elasticsearch",
    "opensearch", "influxdb", "clickhouse",
    "realm", "leveldb", "rocksdb",

    # Authentication and security
    "auth0", "firebase", "supabase",
    "keycloak", "passport", "next-auth",
    "authjs", "lucia", "clerk",
    "jsonwebtoken", "jose", "bcrypt",
    "bcryptjs", "argon2", "crypto-js",
    "node-forge", "helmet", "csrf",
    "csurf", "express-rate-limit",

    # Cloud, infrastructure and deployment
    "aws-sdk", "aws-amplify", "firebase-admin",
    "cloudinary", "vercel", "netlify",
    "serverless", "sst", "pulumi",
    "terraform", "docker", "kubernetes",
    "helm", "consul", "vault",
    "prometheus", "grafana",

    # Monitoring and analytics
    "sentry", "datadog", "newrelic",
    "opentelemetry", "bugsnag",
    "rollbar", "logrocket", "fullstory",
    "posthog", "mixpanel", "amplitude",
    "segment", "google-analytics",
    "gtag", "matomo", "hotjar",

    # Payment and commerce
    "stripe", "paypal", "braintree",
    "adyen", "square", "razorpay",
    "woocommerce", "shopify",

    # Media, video and streaming
    "hls.js", "m3u8-parser", "mpd-parser",
    "dash.js", "shaka-player", "video.js",
    "plyr", "jwplayer", "clappr",
    "flv.js", "mpegts.js", "mux.js",
    "hls-parser", "ffmpeg",

    # File processing and utilities
    "pdf.js", "pdf-lib", "jspdf",
    "pizzip", "jszip", "archiver",
    "sharp", "jimp", "canvas",
    "xlsx", "exceljs", "papaparse",
    "csv-parse", "fast-xml-parser",
    "xml2js", "cheerio", "jsdom",

    # Important package dependencies
    "core-js", "regenerator-runtime",
    "tslib", "whatwg-url", "undici",
    "form-data", "formidable", "multer",
    "compression", "cors", "body-parser",
    "dotenv", "cross-env", "chalk",
    "commander", "yargs", "inquirer",
    "debug", "pino", "winston",
    "morgan", "express-validator",
    "ajv", "joi", "zod", "yup",
    "class-validator", "class-transformer",

    # Additional packages frequently found in bundles
    "kurkle/color", "chartjs-plugin-zoom",
    "chartjs-plugin-datalabels",
    "chartjs-adapter-date-fns",
    "chartjs-adapter-moment",
    "corepack", "npm", "pnpm", "yarn",
)



def _tech_id(name: str) -> str:
    return name.replace("/", "_").replace("@", "").replace(".", "_")


_NON_SECRET_ENV_SUFFIX = (
    r"(?:"
    r"_PORT"
    r"|_TIMEOUT"
    r"|_TTL"
    r"|_EXPIRY"
    r"|_INTERVAL"
    r"|_SIZE"
    r"|_LIMIT"
    r"|_COUNT"
    r"|_LEVEL"
    r"|_MODE"
    r"|_TYPE"
    r"|_NAME"
    r"|_ENABLED"
    r"|_LENGTH"
    r"|_FORMAT"
    r"|_VERSION"
    r"|_ENV"
    r"|_REGION"
    r"|_ZONE"
    r"|_PREFIX"
    r"|_SUFFIX"
    r"|_METHOD"
    r"|_PROTOCOL"
    r"|_ATTEMPTS"
    r"|_RETRIES"
    r"|_DELAY"
    r"|_BUFFER"
    r"|_CHUNK"
    r"|_THRESHOLD"
    r"|_RATIO"
    r"|_WEIGHT"
    r"|_ALGORITHM"
    r")"
)


def build_patterns() -> list[PatternSpec]:
    specs: list[PatternSpec] = []
    add = specs.append

    # ── tokens ──
    add(PatternSpec("tokens", "aws_access_key",
        re_compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"), validator=is_valid_token))
    add(PatternSpec("tokens", "aws_secret_key",
        re_compile(r"""(?i)aws_?secret_?access_?key["'`]?\s*[:=]\s*["'`]?([A-Za-z0-9/+=]{40,43})(?![A-Za-z0-9/+=])"""),
        validator=is_valid_token))
    add(PatternSpec("tokens", "aws_session_token",
        re_compile(r"""(?i)aws_?session_?token["'`]?\s*[:=]\s*["'`]?([A-Za-z0-9/+=]{100,})"""),
        validator=is_valid_token))
    add(PatternSpec("tokens", "gcp_api_key",
        re_compile(r"\b(AIza[0-9A-Za-z_\-]{35})\b"), validator=is_valid_token))
    add(PatternSpec("tokens", "gcp_service_account",
        re_compile(r'("type"\s*:\s*"service_account")')))
    add(PatternSpec("tokens", "github_token",
        re_compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,251})\b"), validator=is_valid_token))
    add(PatternSpec("tokens", "gitlab_token",
        re_compile(r"\b(glpat-[A-Za-z0-9_\-]{20,})"), validator=is_valid_token))
    add(PatternSpec("tokens", "slack_token",
        re_compile(r"\b(xox[baprs]-[A-Za-z0-9\-]{10,})"), validator=is_valid_token))
    add(PatternSpec("tokens", "slack_webhook",
        re_compile(r"(https://hooks\.slack\.com/services/[A-Za-z0-9/]+)"), validator=is_valid_token))
    add(PatternSpec("tokens", "stripe_key",
        re_compile(r"\b((?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{20,})"), validator=is_valid_token))
    add(PatternSpec("tokens", "sendgrid_key",
        re_compile(r"\b(SG\.[A-Za-z0-9_\-]{22,}\.[A-Za-z0-9_\-]{22,})"), validator=is_valid_token))
    add(PatternSpec("tokens", "twilio_key",
        re_compile(r"\b(SK[0-9a-fA-F]{32})\b"), validator=is_valid_token))
    add(PatternSpec("tokens", "mailgun_key",
        re_compile(r"\b(key-[0-9a-f]{32})\b"), validator=is_valid_token))
    add(PatternSpec("tokens", "npm_token",
        re_compile(r"\b(npm_[A-Za-z0-9]{36})\b"), validator=is_valid_token))
    add(PatternSpec("tokens", "pypi_token",
        re_compile(r"\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,})\b"), validator=is_valid_token))
    add(PatternSpec("tokens", "digitalocean_token",
        re_compile(r"\b(dop_v1_[a-f0-9]{64})\b"), validator=is_valid_token))
    add(PatternSpec("tokens", "heroku_key",
        re_compile(r"""(?i)heroku\w*key["'`]?\s*[:=]\s*["'`]?([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})"""),
        validator=is_valid_token))
    add(PatternSpec("tokens", "jwt",
        re_compile(r"\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})\b"),
        validator=is_valid_token))
    add(PatternSpec("tokens", "bearer_token",
        re_compile(r"""(?i)\bBearer\s+([A-Za-z0-9\-._~+/]{20,}=*)"""), validator=is_valid_token))
    add(PatternSpec("tokens", "basic_auth_header",
        re_compile(r"""(?i)\bBasic\s+([A-Za-z0-9+/]{16,}={0,2})"""),
        validator=is_basic_auth))
    add(PatternSpec("tokens", "discord_webhook",
        re_compile(r"(https://discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_\-]+)"),
        validator=is_valid_token))
    add(PatternSpec("tokens", "telegram_bot_token",
        re_compile(r"\b(\d{8,10}:[A-Za-z0-9_\-]{35})\b"), validator=is_valid_token))
    add(PatternSpec("tokens", "generic_api_key",
        re_compile(
            r"(?i)(?:api[_-]?key|apikey|access[_-]?key|auth[_-]?token|"
            r"access[_-]?token|refresh[_-]?token|client[_-]?secret|"
            r"app[_-]?secret|auth[_-]?secret|secret[_-]?token)"
            + _ASSIGN + r"""["'`]([A-Za-z0-9_\-./+=]{8,512})["'`]"""
        ), validator=is_valid_secret_token))

    # ── private keys ──
    add(PatternSpec("private_keys", "private_key_header",
        re_compile(r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED |)PRIVATE KEY(?: BLOCK)?-----)")))
    add(PatternSpec("private_keys", "certificate",
        re_compile(r"(-----BEGIN CERTIFICATE-----)")))

    # ── credentials ──
    add(PatternSpec("credentials", "url_credentials",
        re_compile(r"""(?i)\b[a-z][a-z0-9+.\-]*://([^:@\s/'"]+):([^@\s/'"]+)@"""),
        capture_groups=(2,), validator=is_valid_value))
    add(PatternSpec("credentials", "password_quoted",
        re_compile(
            r"(?i)(?:password|passwd|pwd|passphrase|secret[_-]?key|private[_-]?secret)"
            + _ASSIGN + r"""["'`]([^"'`\n\r]{3,256})["'`]"""
        ), validator=is_valid_secret))
    add(PatternSpec("credentials", "password_unquoted",
        re_compile(
            r"(?i)(?:password|passwd|secret[_-]?key|private[_-]?secret)" + _ASSIGN
            + r"""([^\s,'"`}{;()<>\[\]=][^\s,'"`}{;()<>\[\]]{3,255})"""
        ), validator=is_valid_plain_secret))
    add(PatternSpec("credentials", "env_secret",
        re_compile(
            r"""(?im)^[ \t]*(?:export[ \t]+)?"""
            r"""(?![A-Za-z0-9_]*""" + _NON_SECRET_ENV_SUFFIX + r"""[ \t]*=)"""
            r"""[A-Za-z0-9_]*"""
            r"""(?:SECRET|TOKEN|PASSWORD|PASSWD|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CREDENTIALS?)"""
            r"""[A-Za-z0-9_]*[ \t]*=[ \t]*["']?([^\s"'#]{6,256})"""
        ), validator=is_valid_env_secret))
    add(PatternSpec("credentials", "jwt_secret",
        re_compile(
            r"(?i)(?:jwt[_-]?secret|jwt[_-]?key|signing[_-]?key|jwt[_-]?signing[_-]?secret)"
            + _ASSIGN + r"""["'`]([^"'`\n\r]{8,512})["'`]"""
        ), validator=is_valid_secret))
    add(PatternSpec("credentials", "commented_secret",
        re_compile(
            r"""(?i)(?://|#|/\*)\s*(?:password|passwd|pwd|secret|"""
            r"""api[_-]?key|token|username)\s*[:=]\s*["']?([^\s"'`*/]{3,256})"""
        ), validator=is_valid_value))
    add(PatternSpec("credentials", "connection_string",
        re_compile(
            r"(?i)(?:connection[_-]?string|conn[_-]?str)" + _ASSIGN
            + r"""["'`]([^"'`\n]{8,512})["'`]"""
        ), validator=is_valid_value))

    # ── usernames ──
    add(PatternSpec("usernames", "username",
        re_compile(
            r"(?i)(?<![a-z])(?:username|user_name|userid|user_id|user|login|account[_-]?name)"
            + _ASSIGN + r"""["'`]([^"'`\n\r]{2,128})["'`]"""
        ), validator=is_valid_username))
    add(PatternSpec("usernames", "username_unquoted",
        re_compile(
            r"""(?im)^[ \t]*(?:export[ \t]+)?"""
            r"""(?:[\w\-]*[_-])?"""
            r"""(?:username|user_name|userid|user_id|user|login)\b[ \t]*[:=][ \t]*([^\s"'`#,;(){}\[\]<>.,]{2,128})"""
        ), validator=is_valid_plain_username))

    # ── emails / phones ──
    add(PatternSpec("emails", "email",
        re_compile(
            r"""(?<![\w.+-])([A-Za-z0-9][A-Za-z0-9._%+\-]{0,63}@"""
            r"""[A-Za-z0-9][A-Za-z0-9.\-]{0,253}\.[A-Za-z]{2,24})(?![\w.+-])"""
        ), validator=is_valid_email))
    add(PatternSpec("phone_numbers", "iranian_mobile",
        re_compile(r"""(?<!\d)((?:\+?98|0)9\d{9})(?!\d)""")))
    add(PatternSpec("phone_numbers", "international_phone",
        re_compile(
            r"""(?<![\d+])(\+\d{1,3}[ \t\-]?\d{2,4}[ \t\-]?\d{3,4}[ \t\-]?\d{3,4})(?!\d)"""
        )))

    # ── ip addresses ──
    add(PatternSpec("ips", "ipv4",
        re_compile(
            r"""(?<![\w.])((?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}"""
            r"""(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d))(?!\d|\.\d|\w)"""
        ), validator=is_valid_ip))
    add(PatternSpec("ips", "ipv6",
        re_compile(
            r"""(?<![:\w])((?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}"""
            r"""|(?:[0-9a-fA-F]{1,4}:){1,7}:"""
            r"""|(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}"""
            r"""|(?:[0-9a-fA-F]{1,4}:){1,5}(?::[0-9a-fA-F]{1,4}){1,2}"""
            r"""|(?:[0-9a-fA-F]{1,4}:){1,4}(?::[0-9a-fA-F]{1,4}){1,3}"""
            r"""|(?:[0-9a-fA-F]{1,4}:){1,3}(?::[0-9a-fA-F]{1,4}){1,4}"""
            r"""|(?:[0-9a-fA-F]{1,4}:){1,2}(?::[0-9a-fA-F]{1,4}){1,5}"""
            r"""|[0-9a-fA-F]{1,4}:(?::[0-9a-fA-F]{1,4}){1,6}"""
            r"""|:(?:(?::[0-9a-fA-F]{1,4}){1,7}|:))(?![:\w])"""
        ), validator=is_valid_ip))

    # ── external urls ──
    add(PatternSpec("urls", "http_url",
        re_compile(r"""\b(https?://[^\s'"<>\)\]\},;]{4,2048})"""),
        validator=is_valid_url))

    # ── files and internal paths ──
    add(PatternSpec("files", "file_reference",
        re_compile(
            r"""['"`]([\w\-./\\]{1,200}\.(?:pem|key|crt|cer|p12|pfx|jks|kdbx|env|sql|bak|"""
            r"""backup|dump|log|csv|xlsx?|docx?|pdf|zip|tar|gz|tgz|7z|rar|json|ya?ml|conf|"""
            r"""cfg|ini|properties|db|sqlite3?|sh|bat|ps1|pcap|htpasswd|npmrc|map))['"`]""",
            re_IGNORECASE)))
    add(PatternSpec("paths_internal", "relative_path",
        re_compile(r"""(?<![\w.:/\\])(\.\.?/[\w\-./%]*[\w\-/%])"""),
        validator=is_sensitive_relative_path))
    add(PatternSpec("paths_internal", "module_path",
        re_compile(
            r"""(?:\bfrom\s+|\bimport\s*\(?\s*|\brequire\s*\(\s*)"""
            r"""['"]([./][\w\-./%]{1,200})['"]"""
        ), validator=is_sensitive_relative_path))
    add(PatternSpec("paths_internal", "absolute_internal_path",
        re_compile(r"""['"](/[\w\-./%]{2,200})['"]"""),
        validator=is_internal_route))

    # ── system paths ──
    add(PatternSpec("paths_system", "windows_path",
        re_compile(
            r"""(?<![\w])([A-Za-z]:\\(?:[^\\\s'"<>|:*?\n\r]+\\)*[^\\\s'"<>|:*?\n\r]+)"""
        )))
    add(PatternSpec("paths_system", "unix_system_path",
        re_compile(
            r"""(?<![\w.])(/(?:etc|usr|var|home|root|opt|tmp|bin|sbin|lib|"""
            r"""lib64|boot|dev|proc|sys|mnt|media|srv|run|snap|private|"""
            r"""Volumes|Library|System)(?:/[\w\-\.]+)+)"""
        )))

    # ── api endpoints with a known method ──
    add(PatternSpec("api_endpoints_complete", "endpoint_fetch",
        re_compile(
            r"""\bfetch\s*\(\s*[`'"]([^`'"]+)[`'"]"""
            r"""(?:\s*,\s*\{[^}]*?method\s*:\s*[`'"](\w+)[`'"])?"""
        ), capture_groups=(1,), method_group=2, default_method="GET"))
    add(PatternSpec("api_endpoints_complete", "endpoint_axios_method",
        re_compile(
            r"""axios\s*\.\s*(get|post|put|delete|patch|head|options)\s*\(\s*"""
            r"""[`'"]([^`'"]+)[`'"]"""
        ), capture_groups=(2,), method_group=1))
    add(PatternSpec("api_endpoints_complete", "endpoint_axios_object",
        re_compile(
            r"""axios\s*\(\s*\{"""
            r"""(?=[^}]*?url\s*:\s*[`'"]([^`'"]+)[`'"])"""
            r"""(?=[^}]*?method\s*:\s*[`'"](\w+)[`'"])"""
        ), capture_groups=(1,), method_group=2))
    # $.get / $.getJSON / $.post — verb defines the method.
    add(PatternSpec("api_endpoints_complete", "endpoint_jquery_get",
        re_compile(r"""\$\.get\s*\(\s*[`'"]([^`'"]+)[`'"]"""),
        capture_groups=(1,), default_method="GET"))
    add(PatternSpec("api_endpoints_complete", "endpoint_jquery_getjson",
        re_compile(r"""\$\.getJSON\s*\(\s*[`'"]([^`'"]+)[`'"]"""),
        capture_groups=(1,), default_method="GET"))
    add(PatternSpec("api_endpoints_complete", "endpoint_jquery_post",
        re_compile(r"""\$\.post\s*\(\s*[`'"]([^`'"]+)[`'"]"""),
        capture_groups=(1,), default_method="POST"))
    # $.ajax({url, method}) — order-independent, method optional (GET).
    add(PatternSpec("api_endpoints_complete", "endpoint_jquery_ajax_object",
        re_compile(
            r"""\$\.ajax\s*\(\s*\{"""
            r"""(?=[^}]*?url\s*:\s*[`'"]([^`'"]+)[`'"])"""
            r"""(?=[^}]*?method\s*:\s*[`'"](\w+)[`'"])?"""
        ), capture_groups=(1,), method_group=2, default_method="GET"))
    # $.ajax('url', {method}) — settings on second argument.
    add(PatternSpec("api_endpoints_complete", "endpoint_jquery_ajax_url_settings",
        re_compile(
            r"""\$\.ajax\s*\(\s*[`'"]([^`'"]+)[`'"]\s*,\s*\{"""
            r"""(?=[^}]*?method\s*:\s*[`'"](\w+)[`'"])"""
        ), capture_groups=(1,), method_group=2))
    # $.ajax('url') or $.ajax('url', {settings without method}) — GET default.
    add(PatternSpec("api_endpoints_complete", "endpoint_jquery_ajax_url",
        re_compile(
            r"""\$\.ajax\s*\(\s*[`'"]([^`'"]+)[`'"]"""
            r"""(?!\s*,\s*\{[^}]*?method\s*:\s*[`'"])"""
        ), capture_groups=(1,), default_method="GET"))
    add(PatternSpec("api_endpoints_complete", "endpoint_xhr",
        re_compile(
            r"""\.open\s*\(\s*[`'"]([A-Z]+)[`'"]\s*,\s*[`'"]([^`'"]+)[`'"]"""
        ), capture_groups=(2,), method_group=1))
    add(PatternSpec("api_endpoints_complete", "endpoint_express_route",
        re_compile(
            r"""(?:app|router|server)\s*\.\s*(get|post|put|delete|patch|use|all)\s*\(\s*"""
            r"""['"`]([^'"`]+)['"`]"""
        ), capture_groups=(2,), method_group=1))
    add(PatternSpec("api_endpoints_complete", "endpoint_http_method",
        re_compile(
            r"""(?i)\b(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+[`'"](/[\w\-/{}$.\?=&:]+)[`'"]"""
        ), capture_groups=(2,), method_group=1))
    add(PatternSpec("api_endpoints_complete", "endpoint_requests_python",
        re_compile(
            r"""requests\s*\.\s*(get|post|put|delete|patch|head|options)\s*\(\s*"""
            r"""['"]([^'"]+)['"]"""
        ), capture_groups=(2,), method_group=1))

    # ── api endpoints without a known method ──
    add(PatternSpec("api_endpoints_partial", "api_path_strong",
        re_compile(
            r"""[`'"](/(?:api|rest)/v\d+(?:/[\w\-{}$.\?=&:]*)?"""
            r"""|/v\d+(?:/[\w\-{}$.\?=&:]*)?|/graphql(?:/[\w\-{}$.\?=&:]*)?)[`'"]"""
        )))
    add(PatternSpec("api_endpoints_partial", "api_path_weak",
        re_compile(
            r"""[`'"](/(?:[\w\-]+/)*(?:api|v\d+|graphql|rest)(?:/[\w\-{}$.\?=&:]*)?)[`'"]"""
        )))

    # ── errors and stack traces ──
    add(PatternSpec("errors", "js_stack_frame",
        re_compile(
            r"""\bat\s+(?:(?:[\w$.<>\[\]]+\s+)?\()?([^\s()]+?\.(?:js|mjs|cjs|jsx|ts|tsx):\d+:\d+)\)?"""
        )))
    add(PatternSpec("errors", "python_traceback",
        re_compile(r"""^(Traceback\s+\(most\s+recent\s+call\s+last\))""",
                   re_MULTILINE)))
    add(PatternSpec("errors", "python_frame",
        re_compile(r"""^\s*File\s+["']([^"']+)["'],\s+line\s+(\d+)""",
                   re_MULTILINE)))
    add(PatternSpec("errors", "java_stack_frame",
        re_compile(r"""\bat\s+([\w$.]+\.(?:[\w$]+)\([\w$]+\.java:\d+\))""")))
    add(PatternSpec("errors", "go_panic",
        re_compile(r"""^panic:\s+(.+)$""", re_MULTILINE)))
    add(PatternSpec("errors", "exception_message",
        re_compile(
            r"""^\s*(?:Uncaught\s+)?(?:Error|TypeError|ReferenceError|"""
            r"""SyntaxError|RangeError|EvalError|URIError|DOMException|"""
            r"""ValueError|KeyError|AttributeError|NameError|ImportError|"""
            r"""ModuleNotFoundError|IOError|OSError|RuntimeError|"""
            r"""ZeroDivisionError|IndexError|StopIteration|"""
            r"""NotImplementedError|AssertionError|PermissionError|"""
            r"""FileNotFoundError|RecursionError|MemoryError|"""
            r"""ConnectionError|TimeoutError|OverflowError|"""
            r"""UnicodeDecodeError|UnicodeEncodeError)\s*:\s*(.+)$""",
            re_MULTILINE)))

    # ── technology names and versions ──
    # Matches package.json style, name@1.2.3, CDN urls, Dockerfile FROM and pip pins.
    for tech in _TECHS:
        esc = re_escape(tech)
        add(PatternSpec(
            category="technology",
            type=f"tech.{_tech_id(tech)}",
            regex=re_compile(
                rf"""(?:["']{esc}["']\s*:\s*["'][~^=<>]*\s*([\d][\d\.\-\w+]*))"""
                rf"""|(?:\b{esc}[@/\-]v?(\d+(?:\.\d+)+))"""
                rf"""|(?:cdn\.jsdelivr\.net/npm/{esc}@(\d+(?:\.\d+)+))"""
                rf"""|(?:cdnjs\.cloudflare\.com/ajax/libs/{esc}/(\d+(?:\.\d+)+))"""
                rf"""|(?:unpkg\.com/{esc}@(\d+(?:\.\d+)+))"""
                rf"""|(?:\bFROM\s+{esc}:(\d+(?:\.\d+)*(?:-[a-z0-9\-]+)?))"""
                rf"""|(?:\b{esc}\s*(?:==|>=|~=|<=)\s*v?(\d+(?:\.\d+)+))"""
                rf"""|(?:\b{esc}\s+(?:v|@version)\s*(\d+(?:\.\d+)+))""",
                re_IGNORECASE,
            ),
            capture_groups=(1, 2, 3, 4, 5, 6, 7, 8),
        ))
    # Version banners in JavaScript bundles and license comments.
    add(PatternSpec(
        "technology",
        "tech.banner",
        re_compile(
            r"""(?is)/\*{1,2}[!]?"""
            r"""(?:(?!\*/)[\s\S]){0,1200}?"""
            r"""\*?\s*(?:@name\s+(@?[\w][\w@./-]*\s+@version\s+[\d][\w.+-]*)"""
            r"""|(?:@license\s+)?(@?[\w][\w@./-]*\s+v?[\d][\w.+-]*))"""
        ),
        capture_groups=(1, 2),
    ))
    add(PatternSpec("technology", "tech.generator_meta",
        re_compile(
            r"""(?i)name=["']generator["']\s+content=["']([^"']{2,80})["']"""
        )))

    # ── database and service connection data ──
    add(PatternSpec("database", "db_url",
        re_compile(
            r"""(?i)\b(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|mariadb|"""
            r"""redis|rediss|amqps?|rabbitmq|sqlserver|oracle|cassandra|"""
            r"""couchdb|neo4j|influxdb|clickhouse|memcached)://[^\s'"<>`,;)]+"""
        ), capture_groups=(0,)))
    add(PatternSpec("database", "jdbc_url",
        re_compile(r"""(?i)\bjdbc:[a-z0-9]+:[^\s'"<>`,;)]+"""),
        capture_groups=(0,)))
    add(PatternSpec("database", "db_env_var",
        re_compile(
            r"""(?i)\b(?:DATABASE_URL|DB_URL|MONGO(?:DB)?_URI|REDIS_URL|"""
            r"""AMQP_URL|RABBITMQ_URL|MYSQL_URL|POSTGRES_URL)\s*[:=]\s*["'`]?([^\s"'`]+)"""
        )))
    add(PatternSpec("database", "redis_connection",
        re_compile(
            r"""(?i)\b(?:redis[_-]?host|redis[_-]?port|redis[_-]?password)"""
            r"""\b\s*[:=]\s*["'`]?([^\s"'`]+)"""
        ), validator=is_valid_value))
    add(PatternSpec("database", "mysql_connection",
        re_compile(
            r"""(?i)\b(?:mysql[_-]?host|mysql[_-]?user|mysql[_-]?password)"""
            r"""\b\s*[:=]\s*["'`]?([^\s"'`]+)"""
        ), validator=is_valid_value))

    # ── infrastructure (Docker, Kubernetes, cloud) ──
    add(PatternSpec("infrastructure", "dockerfile_from",
        re_compile(r"""(?m)^FROM\s+([\w./:\-@]+)(?:\s+AS\s+\w+)?""")))
    add(PatternSpec("infrastructure", "docker_compose_image",
        re_compile(r"""(?m)^\s*image:\s*([\w./:\-@]+)""")))
    add(PatternSpec("infrastructure", "aws_arn",
        re_compile(r"\b(arn:aws[\w\-]*:[\w\-]+:[\w\-]*:\d*:[\w\-/.]+)")))
    add(PatternSpec("infrastructure", "k8s_kind",
        re_compile(
            r"""(?m)^(kind:\s+(?:Pod|Service|Deployment|StatefulSet|"""
            r"""DaemonSet|ConfigMap|Secret|Ingress|Job|CronJob|Namespace|"""
            r"""PersistentVolume|PersistentVolumeClaim|ServiceAccount|"""
            r"""Role|RoleBinding|ClusterRole|ClusterRoleBinding))"""
        )))
    add(PatternSpec("infrastructure", "k8s_api_version",
        re_compile(r"""(?m)^(apiVersion:\s+[\w./]+)""")))

    # ── environment variables, browser storage ──
    add(PatternSpec("env_vars", "sensitive_env_var",
        re_compile(
            r"""(?i)\b(?:process\.env\.|process\.env\[['"]|os\.environ(?:\.get)?\s*\(\s*['"]"""
            r"""|os\.environ\[['"]|ENV\[['"]|getenv\s*\(\s*['"])([A-Z_][A-Z0-9_]{3,})"""
        ), validator=is_sensitive_env_name))
    add(PatternSpec("storage", "local_storage_key",
        re_compile(r"""localStorage\.setItem\s*\(\s*['"`]([^'"`]+)['"`]""")))
    add(PatternSpec("storage", "session_storage_key",
        re_compile(r"""sessionStorage\.setItem\s*\(\s*['"`]([^'"`]+)['"`]""")))
    add(PatternSpec("storage", "cookie_set",
        re_compile(
            r"""(?:document\.cookie\s*=\s*['"`]?|\.cookie\s*\(\s*['"])"""
            r"""\s*([^=;'"`\s]+)\s*="""
        )))
    add(PatternSpec("storage", "local_storage_secret",
        re_compile(
            r"""localStorage\.setItem\s*\(\s*['"`]"""
            r"""[A-Za-z0-9_\-]*(?:token|password|passwd|secret|api[_-]?key"""
            r"""|auth|credential|jwt|session|bearer)[A-Za-z0-9_\-]*"""
            r"""['"`]\s*,\s*['"`]([^'"`]{6,512})['"`]""",
            re_IGNORECASE,
        ), validator=is_valid_secret))
    add(PatternSpec("storage", "session_storage_secret",
        re_compile(
            r"""sessionStorage\.setItem\s*\(\s*['"`]"""
            r"""[A-Za-z0-9_\-]*(?:token|password|passwd|secret|api[_-]?key"""
            r"""|auth|credential|jwt|session|bearer)[A-Za-z0-9_\-]*"""
            r"""['"`]\s*,\s*['"`]([^'"`]{6,512})['"`]""",
            re_IGNORECASE,
        ), validator=is_valid_secret))
    add(PatternSpec("storage", "cookie_secret",
        re_compile(
            r"""(?:document\.cookie\s*=\s*['"`]|\.cookie\s*\(\s*['"])"""
            r"""[A-Za-z0-9_\-]*(?:token|password|passwd|secret|api[_-]?key"""
            r"""|auth|credential|jwt|session|bearer)[A-Za-z0-9_\-]*"""
            r"""\s*=\s*([^;'"`]{3,512})""",
            re_IGNORECASE,
        ), validator=is_valid_secret))

    return specs


# ───────────────────────── helpers ─────────────────────────

def parse_size(raw: str) -> int:
    r = raw.strip().upper()
    if not r:
        raise ArgumentTypeError("empty size value")
    units = {"B": 1, "KB": 1024, "MB": 1024 ** 2, "GB": 1024 ** 3, "TB": 1024 ** 4}
    for unit in ("TB", "GB", "MB", "KB", "B"):
        if r.endswith(unit):
            try:
                value = float(r[: -len(unit)].strip())
            except ValueError:
                raise ArgumentTypeError(f"invalid size: {raw}")
            if value < 0:
                raise ArgumentTypeError(f"negative size: {raw}")
            return int(value * units[unit])
    try:
        return int(r)
    except ValueError:
        raise ArgumentTypeError(f"invalid size: {raw}")


def fmt_size(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{int(n)} B" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024.0
    return f"{n:.1f} TB"


def make_preview(content: str, start: int, end: int, context: int = 30) -> str:
    s = max(0, start - context)
    e = min(len(content), end + context)
    piece = " ".join(content[s:e].split())
    return piece if len(piece) <= 200 else piece[:197] + "..."


def parse_comma_list(raw: str | None) -> list[str]:
    if not raw:
        return []
    return [item.strip() for item in raw.split(",") if item.strip()]


def file_ext(path: Path) -> str:
    name = path.name.lower()
    # Handle multi-part extensions like .env.local, .env.production, .gitignore
    if name.startswith(".env."):
        return ".env"
    if name.startswith("."):
        # For dotfiles, return the full suffix including all parts after first dot
        # e.g., ".env.local" -> ".env.local", ".gitignore" -> ".gitignore"
        return name
    return path.suffix.lower()


def detect_kind(path: Path) -> str:
    ext = file_ext(path)
    if ext in PDF_EXTENSIONS:
        return "pdf"
    if ext in OFFICE_EXTENSIONS:
        return "office"
    if ext in IMAGE_EXTENSIONS:
        return "image"
    if ext in ARCHIVE_EXTENSIONS:
        return "archive"
    if ext in TEXT_EXTENSIONS:
        return "text"
    try:
        with path.open("rb") as fh:
            head = fh.read(4096)
    except OSError:
        return "unknown"
    if not head:
        return "text"
    if head.startswith(b"%PDF-"):
        return "pdf"
    if head.startswith(IMAGE_MAGIC):
        return "image"
    if _is_bmp(head):
        return "image"
    if head[:4] == _WEBP_RIFF and head[8:12] == _WEBP_BRAND:
        return "image"
    if head[4:8] == _HEIF_BOX and head[8:12] in _HEIF_BRANDS:
        return "image"
    if head.startswith((b"\xef\xbb\xbf", b"\xff\xfe", b"\xfe\xff")):
        return "text"
    if b"\x00" in head:
        return "binary"
    return "text"


def read_text(path: Path) -> str:
    raw = path.read_bytes()
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw[3:].decode("utf-8", errors="replace")
    if raw.startswith(b"\xff\xfe"):
        return raw[2:].decode("utf-16-le", errors="replace")
    if raw.startswith(b"\xfe\xff"):
        return raw[2:].decode("utf-16-be", errors="replace")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        try:
            return raw.decode("cp1252")
        except UnicodeDecodeError:
            return raw.decode("latin-1", errors="replace")


def extract_printable_strings(data: bytes) -> str:
    return "\n".join(m.decode("utf-8", errors="ignore") for m in PRINTABLE_RE.findall(data))



def is_sensitive_meta_key(key: str) -> bool:
    """
    Detect sensitive metadata keys across EXIF, IPTC, XMP,
    PDF, Office and common system metadata formats.
    """

    low = str(key).casefold().strip()

    # Normalize separators and formatting differences.
    normalized = "".join(ch for ch in low if ch.isalnum())

    if normalized in SENSITIVE_META_KEYS:
        return True

    # Handle GPS keys with different namespace representations:
    # GPS.Latitude, GPSLatitude, GPSInfo.GPSLatitude, etc.
    if normalized.startswith("gps"):

        if "version" in normalized:
            return False

        gps_fields = (
            "latitude",
            "latituderef",
            "longitude",
            "longituderef",
            "altitude",
            "altituderef",
            "datestamp",
            "timestamp",
            "speed",
            "speedref",
            "track",
            "trackref",
            "imgdirection",
            "imgdirectionref",
            "destlatitude",
            "destlatituderef",
            "destlongitude",
            "destlongituderef",
            "destbearing",
            "destbearingref",
            "destdistance",
            "destdistanceref",
            "processingmethod",
            "areainformation",
            "mapdatum",
            "measuremode",
            "status",
            "differential",
            "hpositioningerror",
        )

        return any(normalized.endswith(field) for field in gps_fields)

    return False



def extract_pdf(path: Path) -> tuple[str, dict[str, str]]:
    if not _HAS_PYPDF:
        return "", {}
    reader = _PdfReader(str(path))
    if reader.is_encrypted:
        try:
            opened = reader.decrypt("")
        except Exception:
            opened = 0
        if not opened:
            raise ValueError("encrypted PDF")
    parts: list[str] = []
    for page in reader.pages:
        try:
            parts.append(page.extract_text() or "")
        except Exception:
            pass
        # Link annotations carry URLs that are absent from the page text.
        try:
            for ref in page.get("/Annots") or []:
                action = ref.get_object().get("/A")
                if action is not None:
                    uri = action.get_object().get("/URI")
                    if uri:
                        parts.append(str(uri))
        except Exception:
            pass
    try:
        for name, fld in (reader.get_fields() or {}).items():
            value = getattr(fld, "value", None)
            if value:
                parts.append(f"{name}: {value}")
    except Exception:
        pass
    meta: dict[str, str] = {}
    try:
        for k, v in (reader.metadata or {}).items():
            if v:
                meta[str(k).lstrip("/")] = str(v)[:4096]
    except Exception:
        pass
    return "\n".join(parts), meta



_META_SKIP = frozenset({
    # Existing structural EXIF tags
    "MakerNote",
    "PrintImageMatching",
    "ExifOffset",
    "GPSInfo",
    "InteroperabilityOffset",
    "ComponentsConfiguration",
    "ExifVersion",
    "FlashPixVersion",

    # Image storage and layout information
    "StripOffsets",
    "StripByteCounts",
    "RowsPerStrip",
    "TileOffsets",
    "TileByteCounts",
    "JPEGInterchangeFormat",
    "JPEGInterchangeFormatLength",

    # Technical image properties
    "XResolution",
    "YResolution",
    "ResolutionUnit",
    "YCbCrSubSampling",
    "YCbCrPositioning",
    "PlanarConfiguration",
    "BitsPerSample",
    "SamplesPerPixel",
    "Compression",
    "PhotometricInterpretation",
})


_INFO_SKIP = frozenset({
    # EXIF is extracted separately
    "exif",

    # Color profiles and rendering information
    "icc_profile",
    "transparency",
    "dpi",
    "gamma",
    "chromaticity",
    "srgb",
    "background",

    # JPEG/JFIF technical information
    "progressive",
    "progression",
    "jfif",
    "jfif_version",
    "jfif_unit",
    "jfif_density",
    "adobe",
    "adobe_transform",

    # Animation properties
    "duration",
    "loop",
    "disposal",
    "blend",

    # Image format properties
    "interlace",
    "bits",
    "aspect",
    "tile",
})



def _fmt_number(value: Any) -> str | None:
    """Render int/float/IFDRational as decimal; None for str/bool/others."""
    if isinstance(value, (bool, str)):
        return None
    try:
        return f"{float(value):g}"
    except (TypeError, ValueError):
        return None


def _meta_text(value: Any, *, key: str = "") -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="ignore").replace("\x00", "").strip()[:4096]

    # GPS coordinates: (deg, min, sec) rationals -> DMS string.
    if (key.endswith(("Latitude", "Longitude"))
            and isinstance(value, (tuple, list)) and len(value) == 3):
        try:
            deg, minutes, seconds = (float(x) for x in value)
            return f"{deg:.0f}°{minutes:.0f}'{seconds:.2f}\""
        except (TypeError, ValueError):
            pass

    if isinstance(value, (tuple, list)):
        parts = []
        for item in value:
            if isinstance(item, bytes):
                parts.append(item.decode("utf-8", errors="ignore"))
                continue
            num = _fmt_number(item)
            parts.append(num if num is not None else str(item))
        return ", ".join(parts).replace("\x00", "").strip()[:4096]

    num = _fmt_number(value)
    if num is not None:
        return num
    return str(value).replace("\x00", "").strip()[:4096]


def extract_image_exif(path: Path) -> dict[str, str]:
    """Return EXIF, GPS and embedded text-chunk metadata. Pixels are never read."""
    if not _HAS_PIL:
        return {}
    result: dict[str, str] = {}
    with _PILImage.open(path) as img:
        exif = img.getexif()
        for tag_id, value in exif.items():
            name = _PILExifTags.TAGS.get(tag_id, str(tag_id))
            if name not in _META_SKIP:
                result[name] = _meta_text(value, key=name)
        for ifd_id, table, prefix in (
            (_EXIF_IFD, _PILExifTags.TAGS, ""),
            (_GPS_INFO_IFD, _PILExifTags.GPSTAGS, "GPS."),
        ):
            try:
                ifd = exif.get_ifd(ifd_id)
            except Exception:
                continue
            for tag_id, value in ifd.items():
                name = table.get(tag_id, str(tag_id))
                if name not in _META_SKIP:
                    full_key = prefix + name
                    result[full_key] = _meta_text(value, key=full_key)
        for key, value in img.info.items():
            if key in _INFO_SKIP or not isinstance(value, (str, bytes)):
                continue
            result[str(key)] = _meta_text(value, key=str(key))
    return result


OFFICE_META_RE = re_compile(
    r"<(?:[\w\-]+:)?([\w\-]+)(?:\s[^>]*)?>([^<]{1,512})</(?:[\w\-]+:)?\1>"
)
OFFICE_TAG_RE = re_compile(r"<[^>]+>")

OFFICE_META_FILES = frozenset({
    # OOXML: DOCX, XLSX, PPTX
    "docprops/core.xml",
    "docprops/app.xml",
    "docprops/custom.xml",

    # OpenDocument: ODT, ODS, ODP
    "meta.xml",
})



def extract_office(path: Path) -> tuple[str, dict[str, str]]:
    """Read text and document properties from OOXML/ODF packages (zip of xml)."""
    parts: list[str] = []
    meta: dict[str, str] = {}
    total = 0
    with ZipFile(path) as zf:
        for info in zf.infolist():
            name = info.filename.lower()
            if info.is_dir() or info.file_size > MAX_OFFICE_ENTRY:
                continue
            if not name.endswith((".xml", ".rels")):
                continue
            total += info.file_size
            if total > MAX_OFFICE_TOTAL:
                break
            xml = zf.read(info).decode("utf-8", errors="replace")
            if name in OFFICE_META_FILES:
                for m in OFFICE_META_RE.finditer(xml):
                    meta[m.group(1)] = m.group(2).strip()
            elif name.endswith(".rels"):
                parts.append(xml)
            else:
                parts.append(OFFICE_TAG_RE.sub(" ", xml))
    return "\n".join(parts), meta


# ───────────────────────── scanning ─────────────────────────

def extract_match_value(match: re_Match[str], spec: PatternSpec) -> str | None:
    value: str | None = None
    for g in spec.capture_groups:
        try:
            v = match.group(g)
        except (IndexError, ValueError):
            continue
        if v:
            value = v.strip()
            break
    if value is None:
        value = match.group(0).strip()
    if spec.type == "http_url":
        value = value.rstrip(".,:;)]}'\"`")
    # Dynamic URL/endpoint templates are code, not concrete secrets.
    if value and spec.category in ("urls", "api_endpoints_complete",
                                   "api_endpoints_partial"):
        if "${" in value or "{{" in value:
            return None
    if value and (spec.method_group or spec.default_method):
        method: str | None = None
        if spec.method_group:
            try:
                method = match.group(spec.method_group)
            except (IndexError, ValueError):
                method = None
        method = method or spec.default_method
        if method:
            value = f"{method.upper()} {value}"
    return value or None


def build_line_index(text: str) -> list[int]:
    starts = [0]
    pos = text.find("\n")
    while pos != -1:
        starts.append(pos + 1)
        pos = text.find("\n", pos + 1)
    return starts


def line_col(starts: list[int], pos: int) -> tuple[int, int]:
    # Binary search keeps line lookup O(log n) on very large bundles.
    idx = bisect_right(starts, pos) - 1
    return idx + 1, pos - starts[idx] + 1


def scan_content(
    content: str,
    file_path: str,
    patterns: list[PatternSpec],
    excluded_patterns: tuple[re_Pattern[str], ...],
    source: str = "content",
    fixed_line: int = 0,
) -> list[Finding]:
    findings: list[Finding] = []
    starts = None if fixed_line else build_line_index(content)
    for spec in patterns:
        for match in spec.regex.finditer(content):
            value = extract_match_value(match, spec)
            if not value:
                continue
            if spec.validator and not spec.validator(value):
                continue
            if any(pat.search(value) for pat in excluded_patterns):
                continue
            if starts is None:
                line_no, col = fixed_line, 0
            else:
                line_no, col = line_col(starts, match.start())
                if spec.type in _COMMENT_FILTER_TYPES:
                    line_prefix = content[starts[line_no - 1]:match.start()]
                    if _COMMENT_PREFIX_RE.match(line_prefix):
                        continue
            findings.append(Finding(
                category=spec.category,
                type=spec.type,
                value=value,
                file=file_path,
                line=line_no,
                column=col,
                preview=make_preview(content, match.start(), match.end()),
                source=source,
            ))
    return findings


def scan_file(
    path: Path,
    patterns: list[PatternSpec],
    excluded_categories: frozenset[str],
    excluded_patterns: tuple[re_Pattern[str], ...],
) -> FileResult:
    start = time_perf_counter()

    def elapsed() -> float:
        return (time_perf_counter() - start) * 1000

    try:
        size = path.stat().st_size
    except OSError as exc:
        return FileResult(str(path), 0, "unknown", [], [f"stat: {exc}"],
                          elapsed(), len(patterns), "stat_error")
    try:
        kind = detect_kind(path)
    except Exception as exc:
        return FileResult(str(path), size, "unknown", [], [f"detect: {exc}"],
                          elapsed(), len(patterns), "detect_error")
    if kind == "archive":
        return FileResult(str(path), size, kind, [], [], elapsed(), 0,
                          "archive_skipped")

    errors: list[str] = []
    findings: list[Finding] = []
    content = ""
    metadata: dict[str, str] = {}
    try:
        if kind == "text":
            content = read_text(path)
        elif kind == "pdf":
            content, metadata = extract_pdf(path)
        elif kind == "image":
            metadata = extract_image_exif(path)
        elif kind == "office":
            content, metadata = extract_office(path)
        elif kind == "binary":
            content = extract_printable_strings(path.read_bytes())
    except Exception as exc:
        errors.append(f"{kind}: {exc}")

    if content:
        findings.extend(scan_content(content, str(path), patterns, excluded_patterns))

    
    for key, val in metadata.items():

        value_text = str(val).strip()

        if not value_text:
            continue

        # Scan metadata values using normal detection patterns.
        findings.extend(scan_content(
            f"{key}: {value_text}",
            str(path),
            patterns,
            excluded_patterns,
            source=f"metadata.{kind}",
            fixed_line=-1,
        ))

        # Report identifying metadata keys directly.
        if (
            "metadata" not in excluded_categories
            and is_sensitive_meta_key(key)
        ):
            findings.append(Finding(
                category="metadata",
                type=f"{kind}_tag",
                value=f"{key}: {value_text[:512]}",
                file=str(path),
                line=-1,
                column=0,
                source=f"metadata.{kind}",
            ))

    return FileResult(
        path=str(path),
        size=size,
        kind=kind,
        findings=findings,
        errors=errors,
        duration_ms=elapsed(),
        patterns_checked=len(patterns),
    )


def matches_ext(path: Path, explicit_exts: tuple[str, ...], scan_all: bool) -> bool:
    if scan_all:
        return True
    ext = file_ext(path)
    if explicit_exts:
        return ext in explicit_exts
    return ext == ".js"


def collect_files(
    root: Path,
    explicit_exts: tuple[str, ...],
    scan_all: bool,
    recursive: bool,
    use_default_excludes: bool,
) -> list[Path]:
    if root.is_file():
        return [root]
    if not root.is_dir():
        return []
    result: list[Path] = []
    if recursive:
        for dirpath, dirnames, filenames in os_walk(str(root), followlinks=False):
            if use_default_excludes:
                dirnames[:] = [d for d in dirnames if d not in DEFAULT_EXCLUDES]
            for name in filenames:
                p = Path(dirpath) / name
                if matches_ext(p, explicit_exts, scan_all):
                    result.append(p)
    else:
        try:
            for entry in root.iterdir():
                try:
                    if entry.is_file() and matches_ext(entry, explicit_exts, scan_all):
                        result.append(entry)
                except OSError:
                    continue
        except OSError:
            pass
    return result


class DuplicateTracker:
    """Detects identical files. Size is compared first; SHA-256 is computed
    lazily, and only for files that share a size with an earlier file."""

    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled
        self._by_size: dict[int, list[Path]] = {}
        self._digests: dict[Path, str] = {}

    def _digest(self, path: Path) -> str:
        cached = self._digests.get(path)
        if cached is None:
            h = sha256()
            with path.open("rb") as fh:
                for chunk in iter(lambda: fh.read(1 << 20), b""):
                    h.update(chunk)
            cached = h.hexdigest()
            self._digests[path] = cached
        return cached

    def check(self, path: Path, size: int) -> Path | None:
        if not self.enabled:
            return None
        peers = self._by_size.setdefault(size, [])
        try:
            if peers:
                digest = self._digest(path)
                for other in peers:
                    if self._digest(other) == digest:
                        return other
        except OSError:
            pass
        peers.append(path)
        return None


# ───────────────────────── reporting ─────────────────────────

def aggregate_findings(findings: list[Finding]) -> list[dict[str, Any]]:
    """Merge findings into unique values; one value is reported only once."""
    order = {name: i for i, name in enumerate(CATEGORY_ORDER)}
    grouped: dict[tuple[str, str], dict[str, Any]] = {}
    for f in findings:
        key = (f.value, f.type if f.category == "technology" else "")
        bucket = grouped.get(key)
        if bucket is None:
            bucket = {"value": f.value, "types": {}, "sources": set(),
                      "occurrences": [], "locs": set()}
            grouped[key] = bucket
        bucket["types"].setdefault(f.category, set()).add(f.type)
        bucket["sources"].add(f.source)
        loc = (f.file, f.line)
        if loc not in bucket["locs"]:
            bucket["locs"].add(loc)
            bucket["occurrences"].append({
                "file": f.file, "line": f.line, "column": f.column,
                "preview": f.preview, "source": f.source,
            })

    out: list[dict[str, Any]] = []
    for bucket in grouped.values():
        category = min(bucket["types"], key=lambda c: order.get(c, 999))
        out.append({
            "category": category,
            "type": ", ".join(sorted(bucket["types"][category])),
            "value": bucket["value"],
            "sources": sorted(bucket["sources"]),
            "occurrences": bucket["occurrences"],
        })

    # A path that already appears with an HTTP method is not repeated as a
    # method-less endpoint or as a plain internal path.
    complete_paths = {
        item["value"].split(" ", 1)[-1]
        for item in out if item["category"] == "api_endpoints_complete"
    }
    out = [
        item for item in out
        if not (item["category"] in ("api_endpoints_partial", "paths_internal")
                and item["value"] in complete_paths)
    ]
    out.sort(key=lambda x: (order.get(x["category"], 999), x["type"], x["value"]))
    return out


def format_location(occ: dict[str, Any]) -> str:
    if occ["line"] > 0:
        return f"{occ['file']}:{occ['line']}:{occ['column']}"
    return f"{occ['file']} ({occ['source']})"


def ordered_categories(by_cat: dict[str, Any]) -> list[str]:
    known = [c for c in CATEGORY_ORDER if c in by_cat]
    return known + [c for c in by_cat if c not in CATEGORY_ORDER]





def render_text(report: ScanReport, verbose_level: int) -> str:
    aggregated = aggregate_findings(report.findings)
    lines: list[str] = []
    ap = lines.append

    total_matches = sum(
        len(item["occurrences"]) for item in aggregated
    )

    ap("=" * 72)
    ap("  SenseScan | Sensitive Data Report")
    ap("=" * 72)
    ap(f"  Files scanned      : {report.scanned_files}")
    ap(f"  Unique findings    : {len(aggregated)}")
    ap(f"  Total matches      : {total_matches}")

    if verbose_level >= 3:
        ap(f"  Files skipped      : {report.skipped_files}")
        ap(f"  Scan duration      : {report.duration_sec:.2f}s")

    ap("=" * 72)
    ap("")

    if not aggregated:
        ap("  No sensitive data found.")
        ap("=" * 72)
        return "\n".join(lines)

    # Credentials combines usernames and password findings.
    credentials = {
        "Usernames": [],
        "Passwords": [],
    }

    other_categories: dict[str, list[str]] = {}
    technologies: list[str] = []

    tech_names = {
        _tech_id(name): name
        for name in _TECHS
    }

    for item in aggregated:
        category = item["category"]
        value = item["value"]

        if category == "usernames":
            credentials["Usernames"].append(value)

        elif category == "credentials":
            credentials["Passwords"].append(value)

        elif category == "technology":
            tech_type = item["type"]

            if tech_type.startswith("tech.") and tech_type != "tech.banner" and tech_type != "tech.generator_meta":
                tech_name = tech_names.get(
                    tech_type.removeprefix("tech."),
                    tech_type.removeprefix("tech.")
                )
                technologies.append(f"{tech_name}: {value}")
            else:
                technologies.append(value)

        else:
            other_categories.setdefault(category, []).append(value)

    # Render credentials first.
    if any(credentials.values()):
        ap("Credentials")

        for label in ("Usernames", "Passwords"):
            values = credentials[label]

            if not values:
                continue

            ap(f"  {label}:")

            for value in values:
                ap(f"    - {value}")

            ap("")

    # Render technologies in one section.
    if technologies:
        ap("Technologies")

        for technology in sorted(set(technologies), key=str.lower):
            ap(f"  - {technology}")

        ap("")

    # Render all remaining categories.
    for category in CATEGORY_ORDER:
        if category not in other_categories:
            continue

        values = other_categories[category]

        title = category.replace("_", " ").title()
        ap(title)

        for value in values:
            ap(f"  - {value}")

        ap("")

    if verbose_level >= 4 and report.errors:
        ap("Errors")
        for error in report.errors:
            ap(f"  - {error}")
        ap("")

    ap("=" * 72)

    return "\n".join(lines)





def render_json(report: ScanReport) -> str:
    aggregated = aggregate_findings(report.findings)
    by_cat: dict[str, int] = {}
    by_type: dict[str, int] = {}
    safe_findings = [
            {
                "category": item["category"],
                "type": item["type"],
                "value": item["value"],
                "sources": item["sources"],
                "occurrence_count": len(item["occurrences"]),
            }
            for item in aggregated
        ]
    
    for item in aggregated:
        by_cat[item["category"]] = by_cat.get(item["category"], 0) + 1
        by_type[item["type"]] = by_type.get(item["type"], 0) + 1

    payload = {
        "meta": {
            "tool": "sensitive_scanner",
            "version": TOOL_VERSION,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "started_at": report.started_at,
            "duration_sec": round(report.duration_sec, 3),
            "base_path": report.base_path,
            "platform": sys_platform,
            "files_scanned": report.scanned_files,
            "files_skipped": report.skipped_files,
            "unique_findings": len(aggregated),
            "total_matches": sum(len(i["occurrences"]) for i in aggregated),
        },
        "options": report.options,
        "summary": {"by_category": by_cat, "by_type": by_type},
        "findings": safe_findings,
        "skipped": {
            "large_files": [{"path": p, "size": s} for p, s in report.skipped_large],
            "duplicate_files": [{"path": p, "original": o}
                                for p, o in report.duplicate_files],
        },
        "errors": report.errors,
    }
    return json_dumps(payload, ensure_ascii=False, indent=2)


HTML_STYLE = """:root{--bg:#f6f7fb;--card:#fff;--text:#1d2333;--muted:#667085;--line:#e4e7ec;--accent:#4f46e5;--high:#d92d20;--info:#175cd3}
@media(prefers-color-scheme:dark){:root{--bg:#0f1220;--card:#181c2f;--text:#e8eaf3;--muted:#9aa3b8;--line:#2a3050;--accent:#8b8bff;--high:#ff6b5e;--info:#6aa6ff}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 system-ui,Segoe UI,Roboto,sans-serif}
.wrap{max-width:1100px;margin:0 auto;padding:32px 20px}
h1{margin:0 0 4px;font-size:24px}.sub{color:var(--muted);margin-bottom:24px;word-break:break-all}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin-bottom:24px}
.stat{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px 16px}
.stat b{display:block;font-size:24px}.stat span{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.04em}
input{width:100%;padding:10px 14px;border-radius:10px;border:1px solid var(--line);background:var(--card);color:var(--text);margin-bottom:16px}
details.cat{background:var(--card);border:1px solid var(--line);border-radius:12px;margin-bottom:12px;overflow:hidden}
summary{cursor:pointer;padding:12px 16px;font-weight:600;display:flex;justify-content:space-between;align-items:center}
.count{background:var(--accent);color:#fff;border-radius:999px;padding:0 10px;font-size:12px}
table{width:100%;border-collapse:collapse}td{padding:10px 16px;border-top:1px solid var(--line);vertical-align:top}
code{font:12.5px ui-monospace,Menlo,Consolas,monospace;word-break:break-all}
.tag{display:inline-block;border-radius:6px;padding:1px 8px;font-size:11px;border:1px solid currentColor}
.tag.high{color:var(--high)}.tag.info{color:var(--info)}
.loc{color:var(--muted);font-size:12px;word-break:break-all}
"""

HTML_SCRIPT = (
    "<script>document.getElementById('q').addEventListener('input',function(e){"
    "var t=e.target.value.toLowerCase();"
    "document.querySelectorAll('tr.row').forEach(function(r){"
    "r.style.display=r.textContent.toLowerCase().indexOf(t)>-1?'':'none'})});</script>"
)


def render_html(report: ScanReport) -> str:
    aggregated = aggregate_findings(report.findings)
    by_cat: dict[str, list[dict[str, Any]]] = {}
    for item in aggregated:
        by_cat.setdefault(item["category"], []).append(item)
    total = sum(len(i["occurrences"]) for i in aggregated)
    esc = html_escape
    out = [
        '<!doctype html><html lang="en"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width,initial-scale=1">',
        "<title>Sensitive Data Scan Report</title>",
        f'<style>{HTML_STYLE}</style></head><body><div class="wrap">',
        "<h1>Sensitive Data Scan Report</h1>",
        f'<div class="sub">{esc(report.base_path)} &middot; {esc(report.started_at)}</div>',
        '<div class="stats">',
    ]
    for label, number in (
        ("Files scanned", report.scanned_files),
        ("Files skipped", report.skipped_files),
        ("Unique findings", len(aggregated)),
        ("Total matches", total),
        ("Duration", f"{report.duration_sec:.2f}s"),
    ):
        out.append(f'<div class="stat"><b>{number}</b><span>{label}</span></div>')
    out.append("</div>")
    if not aggregated:
        out.append("<p>No sensitive data found.</p>")
    else:
        out.append('<input id="q" placeholder="Filter findings..." autocomplete="off">')
        for cat in ordered_categories(by_cat):
            items = by_cat[cat]
            sev = "high" if cat in HIGH_SEVERITY else "info"
            title = esc(cat.replace("_", " ").title())
            out.append(
                f'<details class="cat" open><summary>{title}'
                f'<span class="count">{len(items)}</span></summary><table>')
            for item in items:
                match_count = len(item["occurrences"])
                out.append(
                    f'<tr class="row">'
                    f'<td><span class="tag {sev}">{esc(item["type"])}</span></td>'
                    f'<td><code>{esc(item["value"])}</code></td>'
                    f'<td>{match_count} matches</td>'
                    f'</tr>')
            out.append("</table></details>")
        out.append(HTML_SCRIPT)
    out.append("</div></body></html>")
    return "\n".join(out)


def render_report(report: ScanReport, fmt: str, verbose_level: int) -> str:
    if fmt == "json":
        return render_json(report)
    if fmt == "html":
        return render_html(report)
    return render_text(report, verbose_level)


def resolve_format(args: Namespace) -> str:
    if args.format:
        return args.format
    if args.output:
        suffix = Path(args.output).suffix.lower()
        if suffix == ".json":
            return "json"
        if suffix in (".html", ".htm"):
            return "html"
    return "text"


# ───────────────────────── cli ─────────────────────────

def parse_args(argv: list[str]) -> Namespace:
    parser = ArgumentParser(
        prog="sensitive_scanner",
        description="Scan for sensitive data (default: *.js in the current directory only).",
        epilog=(
            "Exit codes: 0=success, 1=findings (with --fail-on-findings), "
            "2=error, 3=no files matched, 130=interrupted"
        ),
    )
    parser.add_argument("-p", "--path", default=None,
                        help="File or directory to scan (default: current directory).")
    parser.add_argument("-r", "--recursive", action="store_true",
                        help="Recurse into subdirectories.")
    parser.add_argument("-a", "--all", dest="scan_all", action="store_true",
                        help="Scan all file types.")
    parser.add_argument("--ext", default=None,
                        help="Comma-separated extensions, e.g. js,ts,py,json.")
    parser.add_argument("--max-size", type=parse_size, default=DEFAULT_MAX_SIZE,
                        help=f"Max file size (default: {fmt_size(DEFAULT_MAX_SIZE)}).")
    parser.add_argument("--exclude", default=None,
                        help="Comma-separated categories to exclude.")
    parser.add_argument("--exclude-pattern", default=None,
                        help="Comma-separated regex patterns to exclude values.")
    parser.add_argument("--no-dedupe", action="store_false", dest="dedupe",
                        help="Scan files even if their content is identical to an earlier file.")
    parser.add_argument("--no-default-excludes", action="store_true",
                        help="Do not skip node_modules, .git, etc. when recursing.")
    parser.add_argument("-v", action="count", default=0,
                        help="Increase verbosity (-v, -vv, -vvv, -vvvv).")
    parser.add_argument("--verbose", type=int, default=None,
                        help="Verbosity level 0-4.")
    parser.add_argument("--output", default=None,
                        help="Write report to file.")
    parser.add_argument("--format", choices=("text", "json", "html"), default=None,
                        help="Report format (default: inferred from --output extension, else text).")
    parser.add_argument("--fail-on-findings", action="store_true",
                        help="Exit 1 if any findings (for CI).")
    parser.add_argument("--no-color", action="store_true",
                        help="Disable ANSI colors.")
    parser.add_argument("--version", action="version",
                        version=f"%(prog)s {TOOL_VERSION}")

    args = parser.parse_args(argv)

    if args.verbose is not None:
        if not 0 <= args.verbose <= 4:
            parser.error("--verbose must be 0..4")
        args.verbosity = args.verbose
    else:
        args.verbosity = min(args.v, 4)
    return args


def check_optional_lib(kind: str) -> str | None:
    if kind == "pdf" and not _HAS_PYPDF:
        return ("pypdf is not installed; PDF text/metadata extraction disabled. "
                "Install with: pip install pypdf")
    if kind == "image" and not _HAS_PIL:
        return ("Pillow is not installed; image metadata extraction disabled. "
                "Install with: pip install pillow")
    return None


def main(argv: list[str] | None = None) -> int:
    for stream in (sys_stdout, sys_stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

    try:
        args = parse_args(argv if argv is not None else sys_argv[1:])
    except SystemExit as exc:
        if isinstance(exc.code, int):
            return exc.code
        return EXIT_SUCCESS if exc.code is None else EXIT_ERROR

    init_colors(args.no_color)
    verbose = args.verbosity
    out_format = resolve_format(args)
    # With json/html on stdout, live progress goes to stderr to keep stdout clean.
    live = sys_stderr if (out_format != "text" and not args.output) else sys_stdout

    def say(message: str) -> None:
        print(message, file=live)

    base = Path(args.path).resolve() if args.path else Path(os_getcwd()).resolve()
    if not base.exists():
        print(Colors.red(f"Error: path does not exist: {base}"), file=sys_stderr)
        return EXIT_ERROR
    if base.is_file() and base.suffix.lower() in ARCHIVE_EXTENSIONS:
        print(Colors.red(f"Error: archive input is not supported: {base.name}"),
              file=sys_stderr)
        return EXIT_ERROR

    explicit_exts: tuple[str, ...] = tuple(
        "." + e.strip().lstrip(".").lower()
        for e in (args.ext or "").split(",") if e.strip()
    )
    scan_all = args.scan_all

    excluded_categories = frozenset(c.lower() for c in parse_comma_list(args.exclude))
    unknown = excluded_categories - ALL_CATEGORIES
    if unknown:
        print(Colors.yellow(
            f"Warning: unknown categories ignored: {', '.join(sorted(unknown))}"),
            file=sys_stderr)

    excluded_pattern_strs = parse_comma_list(args.exclude_pattern)
    compiled_excludes: list[re_Pattern[str]] = []
    for pat in excluded_pattern_strs:
        try:
            compiled_excludes.append(re_compile(pat))
        except Exception as exc:
            print(Colors.red(
                f"Error: invalid --exclude-pattern '{pat}': {exc}"), file=sys_stderr)
            return EXIT_ERROR
    exclude_patterns_tuple = tuple(compiled_excludes)

    try:
        patterns = build_patterns()
    except Exception as exc:
        print(Colors.red(f"Error: failed to build patterns: {exc}"), file=sys_stderr)
        return EXIT_ERROR
    active = [p for p in patterns if p.category not in excluded_categories]

    report = ScanReport(
        base_path=str(base),
        started_at=datetime.now(timezone.utc).isoformat(),
        excluded_categories=sorted(excluded_categories),
        excluded_patterns=excluded_pattern_strs,
        options={
            "recursive": args.recursive,
            "scan_all": scan_all,
            "extensions": list(explicit_exts) if explicit_exts else [".js"],
            "max_size": args.max_size,
            "dedupe": args.dedupe,
            "use_default_excludes": not args.no_default_excludes,
            "verbosity": verbose,
            "format": out_format,
        },
    )

    start = time_perf_counter()
    exit_code = EXIT_SUCCESS
    tracker = DuplicateTracker(args.dedupe)
    warned: set[str] = set()
    # Live progress is only meaningful on a terminal; when the output
    # stream is redirected or piped we skip it to avoid writing one
    # line per scanned file into logs.
    show_progress = verbose == 0 and getattr(live, "isatty", lambda: False)()

    try:
        files = collect_files(
            base,
            explicit_exts=explicit_exts,
            scan_all=scan_all,
            recursive=args.recursive,
            use_default_excludes=not args.no_default_excludes,
        )
        files.sort()

        if not files:
            ext_desc = ", ".join(explicit_exts) if explicit_exts else (
                "all" if scan_all else ".js")
            print(Colors.yellow(
                f"No files matched (filter: {ext_desc}). "
                f"Use --ext or --all to include other file types."),
                file=sys_stderr)
            report.duration_sec = time_perf_counter() - start
            print(render_report(report, out_format, verbose))
            return EXIT_NO_FILES

        say(Colors.cyan(
            f"\n  SenseScan | Starting scan of {len(files)} files\n"
        ))

        for file_index, file_path in enumerate(files, start=1):
            if show_progress:
                line = (
                    f"  Progress: {file_index - 1}/{len(files)}"
                    f" | Scanned: {report.scanned_files}"
                    f" | Skipped: {report.skipped_files}"
                )
                print(f"\r{line.ljust(80)}", end="", flush=True, file=live)

            try:
                size = file_path.stat().st_size
            except OSError as exc:
                report.errors.append(f"{file_path}: {exc}")
                continue

            if size > args.max_size:
                report.skipped_large.append((str(file_path), size))
                report.skipped_files += 1
                if verbose >= 3:
                    say(Colors.yellow(
                        f"  [skip] {file_path.name} ({fmt_size(size)}) > "
                        f"--max-size {fmt_size(args.max_size)}"))
                continue

            original = tracker.check(file_path, size)
            if original is not None:
                report.duplicate_files.append((str(file_path), str(original)))
                report.skipped_files += 1
                if verbose >= 3:
                    say(Colors.dim(f"  [dupe] {file_path.name} == {original}"))
                continue

            if verbose >= 1:
                say(Colors.blue(f"  Scanning: {file_path}"))

            try:
                result = scan_file(file_path, active, excluded_categories,
                                   exclude_patterns_tuple)
            except Exception as exc:
                report.errors.append(f"{file_path}: unhandled {exc}")
                if verbose >= 4:
                    say(Colors.red(f"  error: {traceback_format_exc()}"))
                continue

            report.errors.extend(f"{file_path}: {err}" for err in result.errors)

            if result.skipped_reason:
                report.skipped_files += 1
                if verbose >= 3:
                    say(Colors.dim(f"  [skip] {file_path.name} ({result.skipped_reason})"))
                continue

            if result.kind in ("pdf", "image") and result.kind not in warned:
                warned.add(result.kind)
                warn = check_optional_lib(result.kind)
                if warn:
                    print(Colors.yellow(f"  warning: {warn}"), file=sys_stderr)

            report.scanned_files += 1
            report.file_results.append(result)
            report.findings.extend(result.findings)

            if verbose >= 1:
                say(f"      -> {len(result.findings)} finding(s)")
                for f in result.findings:
                    say(f"         [{f.category}/{f.type}] {f.value}")

            if verbose >= 2:
                found_cats = {f.category for f in result.findings}
                searched_cats = {spec.category for spec in active}
                for cat in sorted(searched_cats - found_cats):
                    say(Colors.dim(f"         (no findings in: {cat})"))

            if verbose >= 3:
                say(Colors.dim(
                    f"         time={result.duration_ms:.1f}ms "
                    f"size={fmt_size(result.size)} "
                    f"patterns={result.patterns_checked} kind={result.kind}"))

            if verbose >= 4:
                for err in result.errors:
                    say(Colors.red(f"         ! {err}"))

    except KeyboardInterrupt:
        print(Colors.yellow("\nInterrupted by user."), file=sys_stderr)
        exit_code = EXIT_INTERRUPTED
    except Exception as exc:
        print(Colors.red(f"Fatal: {exc}"), file=sys_stderr)
        if verbose >= 4:
            print(traceback_format_exc(), file=sys_stderr)
        exit_code = EXIT_ERROR

    if show_progress:
        label = "Scan completed" if exit_code == EXIT_SUCCESS else "Scan stopped"
        line = (
            f"  {label} | Scanned: {report.scanned_files}"
            f" | Skipped: {report.skipped_files}"
        )
        print(f"\r{line.ljust(80)}", file=live)

    report.duration_sec = time_perf_counter() - start
    rendered = render_report(report, out_format, verbose)

    if args.output:
        out_path = Path(args.output)
        try:
            out_path.write_text(rendered + "\n", encoding="utf-8")
        except OSError as exc:
            print(Colors.red(f"Error writing output: {exc}"), file=sys_stderr)
            return EXIT_ERROR
        print(Colors.green(f"Report saved to {out_path}"))
        print(f"  Files scanned: {report.scanned_files} "
              f"(skipped {report.skipped_files})")
        print(f"  Unique findings: {len(aggregate_findings(report.findings))}")
    else:
        if verbose >= 1 and out_format == "text":
            print()
        print(rendered)

    if exit_code == EXIT_SUCCESS and args.fail_on_findings and report.findings:
        exit_code = EXIT_FINDINGS
    return exit_code


if __name__ == "__main__":
    if sys_version_info < (3, 12):
        print("Python 3.12 or newer is required.", file=sys_stderr)
        sys_exit(EXIT_ERROR)
    sys_exit(main())
