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
from time import perf_counter as time_perf_counter
from traceback import format_exc as traceback_format_exc
from typing import Any, Callable
from zipfile import BadZipFile, ZipFile

# Optional dependencies: the tool still runs without them and warns once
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

# ExifTags.IFD was introduced in Pillow 9.4.0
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

# Build output folders (dist, build, ...) are intentionally NOT excluded: bundled JS is ex

DEFAULT_EXCLUDES = frozenset({
    '.git', '.svn', '.hg', '.bzr', '.fossil-settings', 'node_modules', 'bower_components', '.yarn',
    '.pnp', '.pnpm-store', '.venv', 'venv', '__pycache__', '.pytest_cache', '.mypy_cache',
    '.ruff_cache', '.hypothesis', '.tox', '.nox', '.pytype', '.pyre', '.pants.d', '.dmypy.json',
    '.idea', '.vscode', '.vs', '.fleet', '.zed', '.history', '.project', '.settings', '.cache',
    'cache', 'caches', 'tmp', 'temp', '.tmp', '.temp', '.gradle', '.mvn', '.metadata', '.classpath',
    '.factorypath', '.parcel-cache', '.turbo', '.next_cache', '.vite', '.svelte-kit', '.angular',
    '.nuxt', '.output-cache', '.webpack', '.rollup.cache', '.eslintcache', 'coverage',
    '.nyc_output', 'test-results', 'playwright-report', '.jest', '.vitest', '.phpunit.cache',
    '.php-cs-fixer.cache', '.phpstan', '.phpactor', '.phpstorm.meta.php', '.bundle', '.yardoc',
    '.rspec_status', '.gocache', '.serverless', '.docusaurus', '.expo', '.gradle-cache',
    '.bower-cache',
})

TEXT_EXTENSIONS = frozenset({
    '.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.vue', '.svelte', '.astro', '.mdx', '.py',
    '.pyi', '.pyx', '.pxd', '.pxi', '.ipynb', '.java', '.kt', '.kts', '.scala', '.sc', '.groovy',
    '.gvy', '.gradle', '.cs', '.fs', '.fsi', '.fsx', '.vb', '.swift', '.m', '.mm', '.c', '.h',
    '.cpp', '.hpp', '.cc', '.hh', '.cxx', '.hxx', '.rs', '.go', '.zig', '.nim', '.d', '.asm', '.s',
    '.rb', '.php', '.phtml', '.lua', '.pl', '.pm', '.r', '.jl', '.ex', '.exs', '.erl', '.hrl',
    '.hs', '.lhs', '.clj', '.cljs', '.cljc', '.edn', '.dart', '.elm', '.sol', '.vy', '.move', '.sh',
    '.bash', '.zsh', '.fish', '.ps1', '.psm1', '.psd1', '.bat', '.cmd', '.vbs', '.wsf', '.html',
    '.htm', '.xhtml', '.css', '.scss', '.sass', '.less', '.styl', '.ejs', '.hbs', '.handlebars',
    '.mustache', '.twig', '.pug', '.jade', '.liquid', '.j2', '.jinja', '.jinja2', '.erb', '.haml',
    '.slim', '.tpl', '.ftl', '.vm', '.json', '.jsonc', '.json5', '.jsonl', '.ndjson', '.yaml',
    '.yml', '.toml', '.xml', '.svg', '.csv', '.tsv', '.hjson', '.plist', '.properties', '.graphql',
    '.gql', '.proto', '.thrift', '.avsc', '.avdl', '.wsdl', '.xsd', '.sql', '.psql', '.pgsql',
    '.prisma', '.dbml', '.tf', '.tfvars', '.hcl', '.nomad', '.cue', '.nix', '.pp', '.dockerfile',
    '.containerfile', '.ini', '.cfg', '.conf', '.config', '.cnf', '.service', '.socket', '.timer',
    '.target', '.mount', '.automount', '.path', '.rules', '.md', '.markdown', '.mdown', '.rst',
    '.adoc', '.asciidoc', '.txt', '.text', '.log', '.out', '.err', '.trace', '.lock', '.sum',
    '.mod', '.work', '.cmake', '.mk', '.mak', '.makefile', '.bazel', '.bzl', '.buck', '.pem',
    '.pub', '.key', '.asc', '.env', '.gitignore', '.gitattributes', '.gitmodules', '.gitconfig',
    '.editorconfig', '.dockerignore', '.npmrc', '.yarnrc', '.pypirc', '.npmignore',
    '.browserslistrc', '.htaccess', '.htpasswd', '.netrc', '.yarnrc.yml',
})

# Compressed containers and package archives are skipped silently
ARCHIVE_EXTENSIONS = frozenset({
    '.zip', '.zipx', '.jar', '.war', '.ear', '.apk', '.aab', '.ipa', '.whl', '.egg', '.epub',
    '.docx', '.xlsx', '.pptx', '.tar', '.tar.gz', '.tgz', '.tar.bz2', '.tbz', '.tbz2', '.tar.xz',
    '.txz', '.tar.zst', '.tzst', '.tar.lz', '.tar.lzma', '.gz', '.bz2', '.xz', '.lz', '.lzma',
    '.zst', '.br', '.lzo', '.lz4', '.Z', '.7z', '.rar', '.cab', '.arj', '.ace', '.alz', '.arc',
    '.ark', '.lha', '.lzh', '.zoo', '.pak', '.cpio', '.iso', '.img', '.deb', '.rpm', '.dmg', '.pkg',
    '.msi', '.msp', '.crx', '.xpi', '.vsix', '.nupkg', '.snupkg', '.vhd', '.vhdx', '.vmdk',
    '.qcow2',
})

# Images are never content-scanned (no OCR); only their metadata is inspected
IMAGE_EXTENSIONS = frozenset({
    '.jpg', '.jpeg', '.jpe', '.jfif', '.png', '.apng', '.gif', '.bmp', '.dib', '.webp', '.tif',
    '.tiff', '.heic', '.heif', '.heics', '.heifs', '.ico', '.cur', '.avif', '.avifs', '.jxl',
    '.jp2', '.j2k', '.jpf', '.jpx', '.jpm', '.mj2', '.raw', '.dng', '.cr2', '.cr3', '.nef', '.nrw',
    '.arw', '.srf', '.sr2', '.orf', '.rw2', '.raf', '.pef', '.ptx', '.3fr', '.fff', '.iiq', '.k25',
    '.kdc', '.mos', '.mrw', '.rwl', '.x3f', '.psd', '.xcf', '.exr', '.hdr', '.tga', '.icb', '.vda',
    '.vst', '.pcx', '.pbm', '.pgm', '.ppm', '.pnm', '.pam', '.sgi', '.rgb', '.rgba', '.dds', '.ktx',
    '.ktx2', '.jng', '.mng', '.fits', '.fit', '.fts',
})
IMAGE_MAGIC = (
    b'\x89PNG', b'\xff\xd8\xff', b'GIF8', b'II*\x00', b'MM\x00*', b'\x00\x00\x01\x00',
    b'\x00\x00\x02\x00', b'8BPS', b'qoif', b'\x00\x00\x00\x0cjP  ', b'\xffO\xffQ', b'v/1\x01',
)

# IFF containers start with "FORM"; only the image subtypes count, so a plain "FORM" prefi
_IFF_IMAGE_TYPES = frozenset({b'ILBM', b'PBM ', b'ANIM', b'RGBN', b'RGB8', b'YUVN', b'FAXX', b'ACBM', b'PBM\x00', })

_WEBP_RIFF = b"RIFF"
_WEBP_BRAND = b"WEBP"
_HEIF_BOX = b"ftyp"
_HEIF_BRANDS = frozenset({
    b'heic', b'heix', b'hevc', b'hevx', b'heim', b'heis', b'hevm', b'hevs', b'mif1', b'msf1',
    b'avif', b'avis',
})

_BMP_DIB_SIZES = frozenset({12, 16, 40, 52, 56, 64, 108, 124, })

def _is_bmp(head: bytes) -> bool:
    # A bare "BM" prefix would false-positive on text files such as "BMW ..." — require a vali
    if len(head) < 18 or head[:2] != b"BM": return False
    return int.from_bytes(head[14:18], "little") in _BMP_DIB_SIZES

def _is_iff_image(head: bytes) -> bool:
    # "FORM" alone also prefixes non-image IFF files; check the type field
    return head[:4] == b"FORM" and head[8:12] in _IFF_IMAGE_TYPES

PDF_EXTENSIONS = frozenset({'.pdf', })
OFFICE_EXTENSIONS = frozenset({'.docx', '.xlsx', '.pptx', '.doc', '.xls', '.ppt', '.odt', '.ods', '.odp', '.rtf', })

CATEGORY_ORDER = (
    'credentials', 'tokens', 'private_keys', 'database', 'usernames', 'emails', 'phone_numbers',
    'ips', 'urls', 'files', 'paths_internal', 'paths_system', 'api_endpoints_complete',
    'api_endpoints_partial', 'errors', 'technology', 'infrastructure', 'env_vars', 'storage',
    'metadata', 'other',
)
ALL_CATEGORIES = frozenset(CATEGORY_ORDER)
HIGH_SEVERITY = frozenset({'credentials', 'tokens', 'private_keys', 'database', })

# Match printable Unicode: exclude C0/C1 control chars, include tabs
PRINTABLE_RE = re_compile(rb"[^\x00-\x1f\x7f-\x9f]{6,}")
MAX_OFFICE_ENTRY = 64 * 1024 * 1024
MAX_OFFICE_TOTAL = 256 * 1024 * 1024
DEFAULT_MAX_SIZE = 50 * 1024 ** 2  # 50 MB

# Metadata keys (canonical lowercase alphanumeric) reported as findings
SENSITIVE_META_KEYS = frozenset({
    'author', 'creator', 'producer', 'subject', 'keywords', 'artist', 'copyright', 'owner',
    'ownername', 'ownerid', 'username', 'userid', 'fullname', 'firstname', 'lastname',
    'displayname', 'nickname', 'email', 'contact', 'contactinfo', 'title', 'description',
    'imagedescription', 'documentname', 'documenttitle', 'objectname', 'headline', 'caption',
    'captionabstract', 'comment', 'usercomment', 'instructions', 'specialinstructions', 'source',
    'credit', 'byline', 'bylinetitle', 'writereditor', 'jobid', 'identifier',
    'originaltransmissionreference', 'category', 'contentstatus', 'language', 'rights',
    'usageterms', 'license', 'make', 'model', 'cameramodel', 'cameramake', 'cameraownername',
    'cameraowner', 'bodyserialnumber', 'internalserialnumber', 'serialnumber', 'lensserialnumber',
    'lensmodel', 'lensmake', 'lensid', 'lensinfo', 'imageuniqueid', 'imageid', 'imageidentifier',
    'photographicimageserialnumber', 'ownername', 'exifserialnumber', 'photographer', 'software',
    'datetime', 'datetimeoriginal', 'datetimedigitized', 'datetimedigitised', 'offsettime',
    'offsettimeoriginal', 'offsettimedigitized', 'subsectime', 'subsectimeoriginal',
    'subsectimedigitized', 'flashpixversion', 'xpauthor', 'xpcomment', 'xpkeywords', 'xpsubject',
    'xptitle', 'city', 'sublocation', 'province', 'provincestate', 'country', 'countryname',
    'countrycode', 'location', 'locationcreated', 'locationshown', 'datecreated', 'timecreated',
    'digitalcreationdate', 'digitalcreationtime', 'dateexpired', 'datevalidated', 'urgency',
    'destination', 'editstatus', 'releaseDate', 'releaseTime', 'releasedate', 'releasetime', 'xmp',
    'xmpmetadata', 'xmpcreator', 'creatortool', 'metadata', 'metadatadate', 'createdate',
    'modifydate', 'modifieddate', 'creationdate', 'moddate', 'originaldocumentid', 'documentid',
    'instanceid', 'renditionclass', 'versionid', 'derivedfrom', 'managedfrom', 'history',
    'historysoftwareagent', 'historyaction', 'historyinstanceid', 'historywhen',
    'historyparameters', 'label', 'nickname', 'identifier', 'pdfversion', 'trapped', 'creationdate',
    'moddate', 'lastmodifiedby', 'lastprinted', 'producer', 'creator', 'author', 'company',
    'manager', 'application', 'appname', 'applicationname', 'appversion', 'template', 'revision',
    'totaleditingtime', 'lastsavedby', 'lastprintedby', 'revisedby', 'editor', 'reviewer',
    'manager', 'company', 'initialcreator', 'initialcreatorname', 'generator', 'documentstatistics',
    'hostcomputer', 'hostname', 'computername', 'machinename', 'deviceid', 'deviceidentifier',
    'machineid', 'systemid', 'systemname', 'workstation', 'domain', 'networkname', 'created',
    'modified', 'creationtime', 'modificationtime', 'filecreatedate', 'filemodifydate',
    'datecreated', 'datemodified', 'gpslatitude', 'gpslatituderef', 'gpslongitude',
    'gpslongituderef', 'gpsaltitude', 'gpsaltituderef', 'gpsdatestamp', 'gpstimestamp', 'gpsspeed',
    'gpsspeedref', 'gpstrack', 'gpstrackref', 'gpsimage direction', 'gpsimagedirection',
    'gpsimgdirection', 'gpsimgdirectionref', 'gpsdestlatitude', 'gpsdestlatituderef',
    'gpsdestlongitude', 'gpsdestlongituderef', 'gpsdestbearing', 'gpsdestbearingref',
    'gpsdestdistance', 'gpsdestdistanceref', 'gpsprocessingmethod', 'gpsareainformation',
    'gpsmapdatum', 'gpsmeasuremode', 'gpsstatus', 'gpsdifferential', 'gpshpositioningerror',
})

# Keys that are present on almost every camera or office document and carry no identity or
META_LOW_VALUE = frozenset({
    'datetime', 'datetimeoriginal', 'datetimedigitized', 'datetimedigitised', 'offsettime',
    'offsettimeoriginal', 'offsettimedigitized', 'subsectime', 'subsectimeoriginal',
    'subsectimedigitized', 'software', 'creatortool', 'make', 'model', 'cameramodel', 'cameramake',
    'flashpixversion', 'exifversion', 'modifydate', 'createdate', 'metadatadate', 'moddate',
    'creationdate', 'created', 'modified', 'creationtime', 'modificationtime', 'modifieddate',
    'datecreated', 'datemodified', 'filecreatedate', 'filemodifydate', 'revision',
    'totaleditingtime', 'template', 'application', 'appname', 'applicationname', 'appversion',
    'generator', 'documentstatistics', 'language', 'category',
})

# Domains commonly found in JavaScript bundles, third-party libraries, documentation, lice

NOISE_URL_HOSTS = frozenset({
    'w3.org', 'whatwg.org', 'xml.org', 'xmlns.com', 'schemas.xmlsoap.org', 'json-schema.org',
    'schema.org', 'purl.org', 'iana.org', 'ietf.org', 'rfc-editor.org', 'ecma-international.org',
    'unicode.org', 'iso.org', 'opengis.net', 'ogc.org', 'loc.gov', 'wikipedia.org', 'wikimedia.org',
    'wiktionary.org', 'wikibooks.org', 'wikiwand.com', 'mdn.dev', 'mozilla.org',
    'developer.mozilla.org', 'w3schools.com', 'geeksforgeeks.org', 'tutorialspoint.com',
    'freecodecamp.org', 'dev.to', 'css-tricks.com', 'smashingmagazine.com', 'stackoverflow.com',
    'stackexchange.com', 'superuser.com', 'serverfault.com', 'medium.com', 'hashnode.dev',
    'readthedocs.io', 'gitbook.io', 'readme.io', 'docusaurus.io', 'microsoft.com',
    'microsoftonline.com', 'windows.com', 'windows.net', 'office.com', 'office.net', 'asp.net',
    'dotnet.microsoft.com', 'learn.microsoft.com', 'visualstudio.com', 'visualstudio.microsoft.com',
    'aka.ms', 'technet.microsoft.com', 'opensource.org', 'mit-license.org', 'choosealicense.com',
    'spdx.org', 'gnu.org', 'apache.org', 'apache.com', 'fsf.org', 'creativecommons.org',
    'unlicense.org', 'opensource.guide', 'licensezero.com', 'fair.io', 'jquery.com', 'jquery.org',
    'getbootstrap.com', 'bootstrap.com', 'popper.js.org', 'highcharts.com', 'react.dev',
    'reactjs.org', 'vuejs.org', 'angular.dev', 'angular.io', 'svelte.dev', 'emberjs.com',
    'backbonejs.org', 'knockoutjs.com', 'meteor.com', 'nextjs.org', 'nuxt.com', 'nuxtjs.org',
    'gatsbyjs.com', 'astro.build', 'alpinejs.dev', 'htmx.org', 'lit.dev', 'preactjs.com',
    'solidjs.com', 'qwik.dev', 'remix.run', 'mithril.js.org', 'infernojs.org', 'dojo.io',
    'tailwindcss.com', 'bulma.io', 'foundation.zurb.com', 'get.foundation', 'materializecss.com',
    'mui.com', 'material-ui.com', 'ant.design', 'chakra-ui.com', 'mantine.dev', 'radix-ui.com',
    'ui.shadcn.com', 'semantic-ui.com', 'semantic-ui.org', 'uikit.com', 'getuikit.com', 'twind.dev',
    'styled-components.com', 'emotion.sh', 'sass-lang.com', 'lesscss.org', 'lesscss.de',
    'postcss.org', 'autoprefixer.github.io', 'animate.style', 'lodash.com', 'underscorejs.org',
    'momentjs.com', 'day.js.org', 'date-fns.org', 'luxon.dev', 'axios-http.com', 'axios.js.org',
    'bluebirdjs.com', 'ramdajs.com', 'immutable-js.com', 'immerjs.github.io', 'rxjs.dev',
    'core-js.io', 'babeljs.io', 'typescriptlang.org', 'flow.org', 'prettier.io', 'eslint.org',
    'standardjs.com', 'jshint.com', 'jsdoc.app', 'chartjs.org', 'd3js.org', 'echarts.apache.org',
    'apexcharts.com', 'plotly.com', 'vega.github.io', 'nivo.rocks', 'recharts.org', 'amcharts.com',
    'anychart.com', 'fusioncharts.com', 'threejs.org', 'babylonjs.com', 'pixijs.com', 'phaser.io',
    'konvajs.org', 'fabricjs.com', 'paperjs.org', 'p5js.org', 'processing.org', 'raphaeljs.com',
    'chartist.dev', 'chartist-js.org', 'leafletjs.com', 'openlayers.org', 'mapbox.com',
    'maplibre.org', 'openstreetmap.org', 'carto.com', 'here.com', 'tomtom.com', 'arcgis.com',
    'esri.com', 'googlemaps.github.io', 'ckeditor.com', 'tinymce.com', 'quilljs.com', 'tiptap.dev',
    'prosemirror.net', 'codemirror.net', 'microsoft.github.io', 'monaco-editor.dev',
    'highlightjs.org', 'prismjs.com', 'marked.js.org', 'showdownjs.com', 'mathjax.org', 'katex.org',
    'pdfjs.express', 'mozilla.github.io', 'videojs.com', 'plyr.io', 'hlsjs.video-dev.org',
    'dashif.org', 'shaka-player-demo.appspot.com', 'jestjs.io', 'vitest.dev', 'mochajs.org',
    'jasmine.github.io', 'karma-runner.github.io', 'cypress.io', 'playwright.dev', 'selenium.dev',
    'webdriver.io', 'puppeteer.dev', 'testing-library.com', 'storybook.js.org', 'chromatic.com',
    'vite.dev', 'webpack.js.org', 'rollupjs.org', 'esbuild.github.io', 'parceljs.org', 'gulpjs.com',
    'gruntjs.com', 'yeoman.io', 'cdnjs.com', 'cdnjs.cloudflare.com', 'jsdelivr.net', 'unpkg.com',
    'esm.sh', 'skypack.dev', 'jspm.io', 'bundle.run', 'rawgit.com', 'raw.githack.com',
    'code.jquery.com', 'ajax.googleapis.com', 'fonts.googleapis.com', 'fonts.gstatic.com',
    'use.fontawesome.com', 'kit.fontawesome.com', 'stackpath.bootstrapcdn.com',
    'maxcdn.bootstrapcdn.com', 'cdn.jsdelivr.net', 'fontawesome.com', 'fontawesome.io',
    'fontsquirrel.com', 'fonts.com', 'fonts.net', 'googlefonts.github.io',
    'materialdesignicons.com', 'icons8.com', 'iconify.design', 'feathericons.com', 'lucide.dev',
    'heroicons.com', 'simpleicons.org', 'engelschall.com', 'adobe.com', 'ns.adobe.com',
    'autodesk.com', 'oracle.com', 'ibm.com', 'sap.com', 'salesforce.com', 'atlassian.com',
    'jetbrains.com', 'github.io', 'gitlab.io', 'bitbucket.io', 'caniuse.com', 'web.dev',
    'webplatform.org', 'chromium.org', 'developer.chrome.com', 'webkit.org', 'whatwg.github.io',
    'tc39.es', 'github.com', 'gitlab.com', 'bitbucket.org', 'npmjs.com', 'npmjs.org', 'yarnpkg.com',
    'pnpm.io', 'bower.io', 'component.io', 'opencollective.com', 'tidelift.com', 'snyk.io',
    'libraries.io', 'w3.org', 'openxmlformats.org', 'oasis-open.org', 'oasis-open.org',
    'openoffice.org', 'purl.oclc.org', 'purl.org', 'fb.me', 'sheetjs.openxmlformats.org',
    'xmlsoap.org', 'schemas.xmlsoap.org', 'ns.adobe.com', 'xml.org', 'xmlns.com', 'docbook.org',
    'relaxng.org', 'xbrl.org', 'unece.org', 'hl7.org', 'dublincore.org', 'loc.gov', 'rsync.net',
    'apple.com', 'itunes.com', 'gstatic.com', 'schema.org', 'json-schema.org', 'microformats.org',
    'opengis.net', 'ogc.org', 'nist.gov', 'oasis-open.org', 't.me', 'telegram.me', 'telegram.org',
    'twitter.com', 'x.com', 'facebook.com', 'fb.com', 'instagram.com', 'linkedin.com', 'wa.me',
    'whatsapp.com', 'pinterest.com', 'reddit.com', 'tumblr.com', 'vk.com', 'ok.ru', 'discord.com',
    'discord.gg', 'threads.net', 'mastodon.social', 'tiktok.com', 'snapchat.com', 'line.me',
    'skype.com', 'viber.com', 'hootsuite.com', 'buffer.com', 'dummyimage.com', 'placehold.it',
    'placehold.co', 'via.placeholder.com', 'lorempixel.com', 'loremflickr.com', 'picsum.photos',
    'unsplash.com', 'pexels.com', 'pixabay.com', 'gravatar.com', 'google.com', 'google.co.uk',
    'google.de', 'google.ru', 'google.ir', 'gstatic.com', 'googletagmanager.com',
    'googleanalytics.com', 'bing.com', 'yahoo.com', 'duckduckgo.com', 'yandex.com', 'yandex.ru',
    'baidu.com', 'maps.google.com', 'openstreetmap.org', 'wikimapia.org', 'youtube.com',
    'youtube-nocookie.com', 'youtu.be', 'vimeo.com', 'dailymotion.com', 'twitch.tv',
    'soundcloud.com', 'spotify.com', 'wistia.com', 'jwplayer.com', 'brightcove.net', 'ted.com',
    'uicdn.toast.com', 'toast.com', 'tui.io', 'swiperjs.com', 'swiperjs.cn', 'grapesjs.com',
    'cdn.shopify.com', 'static.wixstatic.com', 'wix.com', 'squarespace.com', 'webflow.com',
    'bootstrapcdn.com', 'fontawesome.com', 'typekit.net', 'adobe-fonts.com', 'recaptcha.net',
    'gstatic.cn', 'cloudflare.com', 'cloudflareinsights.com', 'jsdelivr.com', 'bootcss.com',
    'staticfile.org', 'cdn.jsdelivr.net',
})

# File extensions that should not be accepted as email TLDs

# A few entries below are BOTH a common file extension and a delegated country-code TLD
AMBIGUOUS_TLDS = frozenset({'md', 'so', 'sh', 'rs', 'pm', 'ps', 'mov', 'zip', 'cc', })

NON_EMAIL_TLDS = frozenset({
    'png', 'jpg', 'jpeg', 'gif', 'svg', 'webp', 'bmp', 'tif', 'tiff', 'ico', 'icns', 'avif', 'apng',
    'heic', 'heif', 'raw', 'psd', 'eps', 'css', 'scss', 'sass', 'less', 'styl', 'map', 'min',
    'bundle', 'js', 'mjs', 'cjs', 'jsx', 'tsx', 'ts', 'coffee', 'wasm', 'html', 'htm', 'xhtml',
    'xml', 'xsl', 'xslt', 'dtd', 'json', 'jsonld', 'yaml', 'yml', 'toml', 'woff', 'woff2', 'ttf',
    'otf', 'eot', 'mp3', 'wav', 'ogg', 'oga', 'flac', 'aac', 'm4a', 'opus', 'mp4', 'webm', 'avi',
    'mkv', 'mpeg', 'mpg', 'm4v', '3gp', 'pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'odt',
    'ods', 'odp', 'rtf', 'txt', 'csv', 'gz', 'gzip', 'bz2', 'xz', '7z', 'rar', 'tar', 'tgz', 'zst',
    'exe', 'dll', 'dylib', 'bin', 'dat', 'class', 'jar', 'war', 'pyc', 'env', 'ini', 'cfg', 'conf',
    'properties', 'lock', 'log', 'sql', 'bat', 'ps1',
})

USERNAME_NOISE = frozenset({
    'any', 'unknown', 'user', 'users', 'self', 'this', 'me', 'someone', 'somebody', 'nobody',
    'anonymous', 'undefined_user', 'void', 'never', 'object', 'function', 'return', 'default',
    'typeof', 'instanceof', 'new', 'delete', 'null', 'undefined', 'true', 'false', 'nan',
    'infinity', 'string', 'number', 'boolean', 'symbol', 'bigint', 'array', 'date', 'regexp', 'map',
    'set', 'promise', 'error', 'id', 'name', 'value', 'type', 'key', 'label', 'title',
    'description', 'property', 'properties', 'field', 'fields', 'data', 'result', 'response',
    'request', 'parameter', 'params', 'options', 'config', 'configuration', 'metadata', 'prototype',
    'constructor', 'login', 'logout', 'account', 'username', 'user_name', 'userid', 'user_id',
    'email', 'password', 'token', 'access_token', 'refresh_token', 'authorization',
    'authentication', 'test', 'testing', 'demo', 'sample', 'example', 'placeholder', 'dummy',
    'fake', 'temp', 'temporary', 'guest', 'changeme', 'yourname', 'your_name', 'your_username',
    'your_user', 'insert_username', 'enter_username', 'replace_me', 'not_set', 'notset', 'unset',
    'none', 'n/a', 'na', 'nil', 'empty',
})

PLACEHOLDER_VALUES = frozenset({
    '', 'null', 'none', 'nil', 'undefined', 'true', 'false', 'nan', 'inf', 'infinity', 'not_set',
    'notset', 'unset', 'not_provided', 'not_available', 'not_applicable', 'n/a', 'na', 'n.a.',
    'empty', 'missing', 'placeholder', 'insert_here', 'insert_value', 'enter_value', 'replace_me',
    'replace_this', 'replace_with_value', 'fill_me', 'fill_here', 'put_here', 'value_here',
    'secret_here', 'key_here', 'token_here', 'password_here', 'your_value', 'your_secret',
    'your_password', 'your_token', 'your_key', 'your_api_key', 'your_secret_key',
    'your_access_token', 'your_private_key', 'your_client_secret', 'password', 'passwd', 'pwd',
    'secret', 'token', 'apikey', 'api_key', 'api-key', 'secretkey', 'secret_key', 'secret-key',
    'access_token', 'refresh_token', 'auth_token', 'bearer_token', 'private_key', 'client_secret',
    'client_id', 'encryption_key', 'signing_key', 'your_password_here', 'your_api_key_here',
    'your_secret_here', 'your_token_here', 'your_key_here', 'your_secret_key_here',
    'your_access_token_here', 'your_private_key_here', 'your_client_secret_here', 'your-token-here',
    'your-secret-here', 'your-key-here', 'your-password-here', 'your-api-key-here',
    'insert_password', 'insert_token', 'insert_secret', 'insert_api_key', 'enter_password',
    'enter_token', 'enter_secret', 'enter_api_key', 'example', 'sample', 'dummy', 'test', 'testing',
    'fake', 'mock', 'demo', 'prototype', 'fixture', 'test_value', 'test_password', 'test_token',
    'test_secret', 'test_key', 'example_password', 'example_token', 'example_secret', 'example_key',
    'sample_password', 'sample_token', 'sample_secret', 'sample_key', 'dummy_password',
    'dummy_token', 'dummy_secret', 'dummy_key', 'fake_password', 'fake_token', 'fake_secret',
    'fake_key', 'todo', 'fixme', 'tbd', 'xxx', 'xxxx', 'xxxxxx', 'change_me', 'changeme',
    'change-me', 'change_this', 'change-this', 'replace_me', 'replace-me', 'replace_this',
    'replace-this', 'not_configured', 'not_implemented', 'default_value', 'default_password',
    'default_token', 'default_secret', 'default_key', 'redacted', 'masked', 'hidden', 'removed',
    'censored', 'obfuscated', '********', '******', '*****', '****', '***', '...', '???',
    '<redacted>', '<masked>', '<hidden>', '<removed>', '<password>', '<secret>', '<token>', '<key>',
    '<api-key>', '<api_key>', '<your-key>', '<your_key>', '<your-password>', '<your_secret>',
    '[redacted]', '[masked]', '[hidden]', '[password]', '[secret]', '[token]', '[api_key]',
    '[your_api_key]', 'string', 'integer', 'int', 'boolean', 'bool', 'float', 'double', 'long',
    'short', 'char', 'byte', 'bytes', 'bytearray', 'object', 'array', 'list', 'tuple', 'dict',
    'dictionary', 'set', 'frozenset', 'number', 'bigint', 'symbol', 'void', 'unknown', 'never',
    'any', 'uuid', 'optional', 'union', 'date', 'datetime', 'regexp', 'function', 'promise',
    'process.env', 'import.meta.env', 'os.environ', 'environment_variable', 'env_variable',
    'env_var', 'your_env', 'your_environment', 'your_config', 'your_configuration',
})

PLACEHOLDER_EMAILS = frozenset({
    'user@example.com', 'example@example.com', 'test@test.com', 'email@example.com',
    'name@example.com', 'you@example.com', 'user@domain.com', 'admin@example.com',
    'info@example.com', 'noreply@example.com', 'no-reply@example.com', 'user@example.org',
    'user@example.net', 'someone@example.com', 'user@localhost', 'test@example.com',
    'testing@example.com', 'demo@example.com', 'sample@example.com', 'dummy@example.com',
    'fake@example.com', 'foo@example.com', 'bar@example.com', 'john@example.com',
    'jane@example.com', 'john.doe@example.com', 'jane.doe@example.com', 'first.last@example.com',
    'firstname.lastname@example.com', 'contact@example.com', 'support@example.com',
    'admin@example.org', 'admin@example.net', 'test@example.org', 'test@example.net',
    'email@example.org', 'email@example.net', 'name@example.org', 'name@example.net',
    'noreply@example.org', 'noreply@example.net', 'no-reply@example.org', 'no-reply@example.net',
    'test@test.org', 'test@test.net', 'demo@demo.com', 'sample@sample.com', 'user@test.com',
    'admin@test.com', 'foo@bar.com', 'foo@localhost', 'test@localhost', 'example@localhost',
    'user@example.edu', 'admin@example.edu', 'test@example.edu', 'example@example.edu',
})

PLACEHOLDER_EMAIL_DOMAINS = frozenset({
    'example.com', 'example.org', 'example.net', 'example.edu', 'example.test', 'example.invalid',
    'test', 'test.com', 'test.org', 'test.net', 'test.local', 'testing', 'testing.local', 'demo',
    'demo.com', 'demo.local', 'sample', 'sample.com', 'dummy', 'dummy.com', 'domain.com',
    'domain.org', 'domain.net', 'yourdomain.com', 'your-domain.com', 'example-domain.com',
    'placeholder.com', 'placeholder.local', 'fake.com', 'fake.local', 'email.com', 'email.org',
    'email.net', 'mail.local', 'mail.test', 'localhost', 'local', 'localdomain', 'internal',
    'invalid', 'dev.local', 'test.local', 'example.local', 'localhost.localdomain',
})

class Colors:
    enabled: bool = True

    @classmethod
    def paint(cls, code: str, text: str) -> str: return f"\033[{code}m{text}\033[0m" if cls.enabled else text

    @classmethod
    def red(cls, t: str) -> str: return cls.paint("31", t)

    @classmethod
    def green(cls, t: str) -> str: return cls.paint("32", t)

    @classmethod
    def yellow(cls, t: str) -> str: return cls.paint("33", t)

    @classmethod
    def blue(cls, t: str) -> str: return cls.paint("34", t)

    @classmethod
    def cyan(cls, t: str) -> str: return cls.paint("36", t)

    @classmethod
    def dim(cls, t: str) -> str: return cls.paint("2", t)

def init_colors(no_color: bool = False) -> None:
    if no_color or os_environ.get("NO_COLOR"):
        Colors.enabled = False
        return
    if sys_platform == "win32":
        # Windows consoles need ANSI processing switched on explicitly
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
    # When set, the HTTP method found in this group is prefixed to the value
    method_group: int = 0
    # Fallback method when method_group is set but did not match (e.g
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

# validators

def is_valid_value(value: str, min_len: int = 3) -> bool:
    v = value.strip().strip("'\"`")

    if len(v) < min_len: return False

    low = v.casefold()

    if low in PLACEHOLDER_VALUES: return False

    # Environment variable and template references
    if low.startswith(("${", "{{", "<%", "process.env", "import.meta.env", "os.environ", "getenv(", "%(")): return False

    if any(marker in v for marker in ("${", "{{", "<%")): return False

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
    if len(set(v)) == 1: return False

    return True

# Identifier-like values are code references, not actual secrets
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
_COMMENT_FILTER_TYPES = frozenset({'password_unquoted', 'username_unquoted', })

def looks_like_code(value: str) -> bool: return bool(CODE_REFERENCE_RE.match(value.strip().strip("'\"`")))

# Tokens that spell out the absence of a value rather than a value
_PLACEHOLDER_TOKENS = frozenset({
    'no-api-key', 'no-api-key-here', 'no-token', 'no-secret', 'api-key-here', 'token-here',
    'secret-here', 'key-here', 'not-set', 'notset', 'not-configured', 'unconfigured', 'missing',
    'undefined', 'null', 'none', 'nokey', 'no-key', 'please-set', 'set-me', 'todo', 'fixme',
})

_PLACEHOLDER_TOKEN_AFFIXES = (
    'no-api-key', 'no_api_key', 'no-token', 'no_token', '-not-set', '_not_set', '-here', '_here',
    '-goes-here', '_goes_here', '-placeholder', '_placeholder',
)

def is_valid_secret(value: str) -> bool:
    v = value.strip().strip("'\"`")
    if not is_valid_value(v): return False
    if any(c.isspace() for c in v): return False
    if v.startswith(("/", "./", "../", "http://", "https://")): return False
    return not looks_like_code(v)

def is_valid_plain_secret(value: str) -> bool:
    v = value.strip()
    if not is_valid_value(v): return False
    if v.startswith(("$", "@", "*", "!", "&")): return False
    return not looks_like_code(v)

def is_valid_env_secret(value: str) -> bool:
    v = value.strip()
    if not is_valid_value(v): return False
    if v.startswith(("$", "@", "*", "&")): return False
    return not looks_like_code(v)

def is_basic_auth(value: str) -> bool:
    # A real Basic header decodes to "user:password"; ordinary words do not
    try:
        raw = b64decode(value + "=" * (-len(value) % 4), validate=True)
    except Exception:
        return False
    return b":" in raw

def is_valid_token(value: str) -> bool:
    v = value.strip().strip("'\"`")
    if not v or len(v) < 8: return False
    low = v.lower()
    if low.startswith(("your_", "your-")) or any(
        m in low for m in ("example", "sample", "placeholder", "dummy", "fake")
    ):
        return False
    # Configuration files often write a pronoun instead of a value, e.g
    if low in _PLACEHOLDER_TOKENS: return False
    if any(low.startswith(p) or low.endswith(p) for p in _PLACEHOLDER_TOKEN_AFFIXES): return False
    alnum = [c for c in v if c.isalnum()]
    if not alnum: return False
    counts: dict[str, int] = {}
    for c in alnum: counts[c] = counts.get(c, 0) + 1
    return max(counts.values()) / len(alnum) <= 0.6

def is_valid_secret_token(value: str) -> bool: return is_valid_secret(value) and is_valid_token(value)

def is_valid_email(value: str) -> bool:
    v = value.strip().lower()
    if v in PLACEHOLDER_EMAILS: return False
    if "@" not in v or v.count("@") != 1: return False
    local, _, domain = v.partition("@")
    if not local or not domain or "." not in domain: return False
    for bad in PLACEHOLDER_EMAIL_DOMAINS:
        if domain == bad or domain.endswith("." + bad): return False
    if len(v) > 254 or len(local) > 64: return False
    if domain.startswith(".") or domain.endswith(".") or ".." in v: return False
    if any(c in v for c in " \t\r\n()[]{}<>,;:"):
        return False
    tld = domain.rsplit(".", 1)[-1]
    if tld in AMBIGUOUS_TLDS:
        # A file extension and a delegated ccTLD share the same string
        labels = [p for p in domain.split(".") if p]
        return len(labels) >= 2 and len(labels[-2]) >= 3
    return len(tld) >= 2 and tld.isalpha() and tld not in NON_EMAIL_TLDS

# Numbers used in documentation, keyboard-mash samples and formatters
_SAMPLE_PHONES = frozenset({
    '09123456789', '9123456789', '989123456789', '09120000000', '9120000000', '989120000000',
    '09121111111', '09122222222', '09123333333', '09351234567', '09350000000', '09360000000',
    '01234567890', '1234567890', '123456789', '1111111111', '0000000000', '9999999999',
})

_SAMPLE_PHONE_TAILS = frozenset({
    '12345678', '123456789', '00000000', '000000000', '11111111', '22222222', '33333333',
    '44444444', '55555555', '66666666', '77777777', '88888888', '99999999', '87654321',
})

def is_valid_file_reference(value: str) -> bool:
    """Reject resource-name literals from UI frameworks (Qt, WPF, Java).

    Qt writes style keys as "CHECKBOX.PROPERTIES", "ON.KEY" and
    "PIVOT.ITEM.PROPERTIES": an all-caps word before a resource extension is
    a control name, not a file path.
    """
    v = value.strip().strip("'\"`")
    if not v: return False
    stem = v.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
    base, _, extension = stem.rpartition(".")
    if not base or not extension: return False
    # All-caps stems with no lowercase are framework resource identifiers
    if base.isupper() and base.replace(".", "").replace("_", "").replace("-", "").isalpha(): return False
    if stem.upper() in _RESOURCE_NAME_LITERALS: return False
    # A bare filename in the project root with no directory and a name that is a single generi
    return True

_RESOURCE_NAME_LITERALS = frozenset({
    'ON.KEY', 'OFF.KEY', 'CANCEL.KEY', 'OK.KEY', 'CHECKBOX.PROPERTIES', 'EDITBOX.PROPERTIES',
    'FONT.PROPERTIES', 'LABEL.PROPERTIES', 'LISTBOX.PROPERTIES', 'OBJECT.PROPERTIES',
    'PUSHBUTTON.PROPERTIES', 'SCROLLBAR.PROPERTIES', 'COMBOBOX.PROPERTIES',
    'PIVOT.FIELD.PROPERTIES', 'PIVOT.ITEM.PROPERTIES',
})

_SENSITIVE_STORAGE_MARKERS = (
    'token', 'password', 'passwd', 'secret', 'apikey', 'api-key', 'api_key', 'auth', 'credential',
    'jwt', 'session', 'bearer', 'refresh', 'access', 'private', 'id_token', 'idtoken',
)

def is_sensitive_storage_key(value: str) -> bool:
    """A web-storage key matters only when its name marks it as sensitive."""
    low = value.strip().casefold()
    if not low or len(low) < 3: return False
    return any(marker in low for marker in _SENSITIVE_STORAGE_MARKERS)

def is_valid_phone(value: str) -> bool:
    """Reject documented sample numbers and digit runs that cannot be real."""
    digits = "".join(ch for ch in value if ch.isdigit())
    try:
        digits = "".join(str(int(ch)) for ch in digits)
    except ValueError:
        digits = "".join(ch for ch in digits if ch.isascii())
    if len(digits) < 8: return False
    # 09123456789 / 09120000000 are the numbers every tutorial uses
    national = digits.lstrip("98") if digits.startswith("98") else digits
    candidates = {digits, national}
    if national.startswith("0"):
        candidates.add(national[1:])
    else:
        candidates.add("0" + national)
    if candidates & _SAMPLE_PHONES: return False
    tail = digits[-8:]
    if tail in _SAMPLE_PHONE_TAILS: return False
    # A run of one repeated digit is a formatter artefact, not a number
    body = digits[-9:] if len(digits) >= 9 else digits
    if len(set(body)) == 1: return False
    return True

def is_valid_username(value: str) -> bool:
    v = value.strip()
    if not is_valid_value(v, min_len=2): return False
    if v.isdigit(): return False
    if any(c in v for c in " \t\r\n{}\"'`"): return False
    if v.upper() in ("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"): return False
    if v.startswith(("/", ".")) or v.lower() in USERNAME_NOISE: return False
    if v.casefold() in USERNAME_NOISE: return False
    return not looks_like_code(v)

def is_valid_plain_username(value: str) -> bool: return is_valid_username(value) and not looks_like_code(value)

def is_valid_url(value: str) -> bool:
    v = value.strip().rstrip(".,;:)]}'\"`")
    if not v.startswith(("http://", "https://")): return False
    if len(v) < 10 or len(v) > 2048: return False
    if any(c in v for c in " \t\r\n\"'<>"): return False
    rest = v.split("://", 1)[1]
    if not rest or rest.startswith("/"): return False
    authority = rest.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    host = authority.rsplit("@", 1)[-1].split(":")[0].lower()
    if not host or host.startswith(".") or host.endswith("."): return False
    # A host needs a dotted, resolvable name or be an explicit loopback / single-label dev hos
    if "." not in host and host not in ("localhost", "[::1]"): return False
    # A non-ASCII host is a placeholder in template code ("https://тест")
    if not host.isascii(): return False
    # Template placeholders that survived into the bundle
    lowered = v.casefold()
    if "/path/to/" in lowered or lowered.startswith(("http://path", "https://path")): return False
    return not any(host == n or host.endswith("." + n) for n in NOISE_URL_HOSTS)

def is_valid_ip(value: str) -> bool:
    v = value.strip()
    try:
        ip_address(v)
    except ValueError:
        return False
    # A dotted quad with every octet in the version-number range is far more likely a version
    if ":" not in v:
        octets = v.split(".")
        if len(octets) == 4 and all(o.isdigit() and 0 <= int(o) <= 9 for o in octets): return False
    # Only the IPv4 broadcast address is rejected
    return v != "255.255.255.255"

_SYSTEM_PREFIXES = (
    '/etc/', '/usr/', '/var/', '/home/', '/root/', '/opt/', '/tmp/', '/bin/', '/sbin/', '/lib/',
    '/lib64/', '/boot/', '/dev/', '/proc/', '/sys/', '/mnt/', '/media/', '/srv/', '/run/', '/snap/',
    '/lost+found/', '/selinux/', '/sysroot/', '/usr/local/', '/usr/X11R6/', '/usr/pkg/',
    '/usr/ports/', '/usr/src/', '/usr/obj/', '/var/tmp/', '/var/log/', '/var/run/', '/var/cache/',
    '/var/lib/', '/var/spool/', '/var/mail/', '/var/lock/', '/System/', '/Library/',
    '/Applications/', '/Users/', '/private/', '/Volumes/', '/Network/', '/cores/', '/dev/fd/',
    'C:\\Windows\\', 'C:\\Program Files\\', 'C:\\Program Files (x86)\\', 'C:\\ProgramData\\',
    'C:\\Users\\', 'C:\\System Volume Information\\', 'C:\\$Recycle.Bin\\', '\\Windows\\',
    '\\Program Files\\', '\\Program Files (x86)\\', '\\ProgramData\\',
    '\\System Volume Information\\', '\\$Recycle.Bin\\', '\\\\',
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
    '.js', '.mjs', '.cjs', '.jsx', '.ts', '.tsx', '.mts', '.cts', '.vue', '.svelte', '.astro',
    '.css', '.scss', '.sass', '.less', '.styl', '.html', '.htm', '.xhtml', '.map', '.woff',
    '.woff2', '.ttf', '.otf', '.eot', '.svg', '.ico', '.png', '.jpg', '.jpeg', '.gif', '.webp',
    '.avif', '.bmp', '.tif', '.tiff', '.mp3', '.mp4', '.webm', '.ogg', '.wav', '.m4a', '.mov',
    '.wasm',
)

_COMMON_REL_DIRS = frozenset({
    'node_modules', 'bower_components', 'jspm_packages', 'web_modules', '_framework', '_content',
    '.next', '.nuxt', '.output', '.angular', '.svelte-kit', '.astro', '.turbo', '.vercel',
    '.netlify', 'static', 'public', 'assets', 'images', 'img', 'fonts', 'media', 'icons', 'dist',
    'build', 'out', 'output', 'release', 'coverage', 'src', 'source', 'app', 'components', 'pages',
    'views', 'layouts', 'templates', 'partials', 'modules', 'features', 'scripts', 'styles', 'css',
    'js', 'scss', 'sass', 'lib', 'libs', 'vendor', 'vendors', 'packages', 'third_party',
    'third-party', 'external', 'docs', 'documentation', 'examples', 'samples', 'fixtures', 'mocks',
    'test', 'tests', '__tests__', '__mocks__',
})

def is_sensitive_relative_path(value: str) -> bool:
    """Filter common frontend imports while preserving information-leak paths."""
    v = value.strip()
    normalized = v.casefold().replace("\\", "/")

    # Parent-directory traversal may reveal filesystem layout
    parts = normalized.split("/")

    if ".." in parts: return True

    # Generic frontend module/file imports are noise
    if normalized.endswith(_COMMON_FRONTEND_EXTS): return False

    # Ignore paths containing common frontend directories
    parts = [p for p in parts if p and p != "."]

    if any(p in _COMMON_REL_DIRS for p in parts): return False

    return True

# Static asset paths carry no leaked endpoint information: icons, images, fonts, styleshee
_ASSET_EXTENSIONS = frozenset({
    '.svg', '.png', '.jpg', '.jpeg', '.gif', '.webp', '.avif', '.ico', '.bmp', '.tif', '.tiff',
    '.cur', '.apng', '.woff', '.woff2', '.ttf', '.otf', '.eot', '.css', '.scss', '.sass', '.less',
    '.styl', '.map', '.mp3', '.mp4', '.webm', '.ogg', '.oga', '.wav', '.m4a', '.mov', '.avi',
    '.mkv', '.flac', '.aac', '.opus', '.chunk', '.hot-update.json',
})

# Directories that only ever hold UI assets
_ASSET_DIRECTORIES = frozenset({
    'icons', 'icon', 'img', 'images', 'image', 'svg', 'svgs', 'fonts', 'font', 'css', 'styles',
    'stylesheets', 'scss', 'sass', 'assets', 'static', 'public', 'media', 'sprites', 'thumbnails',
    'thumb', 'thumbnails', 'avatars', 'avatar', 'pictures', 'photos',
})

# Segments that make an otherwise static-looking path interesting again
_SENSITIVE_PATH_SEGMENTS = frozenset({
    'admin', 'api', 'backup', 'backups', 'config', 'configs', 'credential', 'credentials', 'db',
    'debug', 'deploy', 'dump', 'dumps', 'env', 'internal', 'key', 'keys', 'logs', 'private',
    'secret', 'secrets', 'settings', 'sql', 'staging', 'test', 'tests', 'token', 'tokens', 'upload',
    'uploads', 'user', 'users', 'backup.sql',
})

def _path_is_static_asset(normalized: str) -> bool:
    lowered = normalized.casefold().rstrip("/")
    parts = {p for p in lowered.split("/") if p}
    # Never suppress a path that lives in a sensitive directory
    if parts & _SENSITIVE_PATH_SEGMENTS: return False
    if any(lowered.endswith(ext) for ext in _ASSET_EXTENSIONS): return True
    # Extension-less asset paths below an icon/image/font directory
    segments = [p for p in lowered.split("/") if p]
    return any(segment in _ASSET_DIRECTORIES for segment in segments[:-1])

def _path_is_degenerate(normalized: str) -> bool:
    """Pure separators and dot segments reveal nothing about the target."""
    stripped = normalized.strip("/")
    if not stripped: return True
    return all(part in ("", ".", "..") for part in stripped.split("/"))

def is_api_like_path(value: str) -> bool:
    """A "weak" API path is only reported when it is not a static asset.

    "/icons/v2/user.icon.svg" contains "v2" and therefore matched the weak
    endpoint pattern, but it is an icon, not an API route.
    """
    normalized = value.strip().replace("\\", "/")
    if _path_is_static_asset(normalized): return False
    return not _path_is_degenerate(normalized)

def is_internal_route(value: str) -> bool:
    normalized = value.strip().replace("\\", "/")
    normalized_lower = normalized.casefold()

    if _path_is_degenerate(normalized): return False
    if _path_is_static_asset(normalized): return False

    system_prefixes = tuple(prefix.replace("\\", "/").casefold() for prefix in _SYSTEM_PREFIXES)

    return (not normalized_lower.startswith(system_prefixes) and not _API_LIKE_RE.search(normalized))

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

# patterns

# Separator between a key and its value: optional closing quote of the key, then ":", ":="
_ASSIGN = r"""["'`]?\s*(?::=|:|=)\s*"""

_TECHS = (
    'react', 'react-dom', 'preact', 'vue', 'vue-router', 'nuxt', 'angular', 'svelte', 'sveltekit',
    'solid-js', 'alpinejs', 'lit', 'astro', 'qwik', 'ember', 'backbone', 'mithril', 'marko',
    'stencil', 'next', 'nextjs', 'remix', 'gatsby', 'gridsome', 'redwoodjs', 'analog', 'jquery',
    'jquery-ui', 'bootstrap', 'tailwindcss', 'bulma', 'foundation', 'semantic-ui', 'fomantic-ui',
    'materialize', 'material-ui', 'mui', 'chakra-ui', 'ant-design', 'antd', 'mantine', 'radix-ui',
    'shadcn', 'primereact', 'primevue', 'vuetify', 'quasar', 'element-plus', 'naive-ui',
    'headlessui', 'daisyui', 'flowbite', 'uikit', 'ionic', 'framework7', 'tamagui', 'fluentui',
    'lodash', 'underscore', 'ramda', 'rxjs', 'immer', 'axios', 'got', 'superagent', 'ky',
    'node-fetch', 'whatwg-fetch', 'jquery-validation', 'moment', 'dayjs', 'date-fns', 'luxon',
    'numeral', 'decimal.js', 'big.js', 'uuid', 'nanoid', 'classnames', 'clsx', 'dompurify',
    'sanitize-html', 'marked', 'markdown-it', 'showdown', 'highlight.js', 'prismjs',
    'monaco-editor', 'codemirror', 'quill', 'tiptap', 'ckeditor', 'tinymce', 'fullcalendar',
    'fabric', 'konva', 'interactjs', 'sortablejs', 'dragula', 'gsap', 'animejs', 'three',
    'babylonjs', 'd3', 'chart.js', 'highcharts', 'echarts', 'apexcharts', 'recharts', 'plotly.js',
    'vis-network', 'leaflet', 'mapbox-gl', 'openlayers', 'ol', 'pixi.js', 'phaser', 'redux',
    'redux-toolkit', 'mobx', 'zustand', 'recoil', 'jotai', 'valtio', 'pinia', 'vuex', 'nanostores',
    'effector', 'xstate', 'webpack', 'vite', 'rollup', 'esbuild', 'parcel', 'turbopack', 'rspack',
    'farm', 'rolldown', 'babel', 'swc', 'typescript', 'gulp', 'grunt', 'browserify', 'snowpack',
    'lerna', 'nx', 'turborepo', 'rush', 'tsup', 'unbuild', 'jest', 'mocha', 'chai', 'jasmine',
    'vitest', 'cypress', 'playwright', 'puppeteer', 'webdriverio', 'selenium', 'testing-library',
    'sinon', 'eslint', 'prettier', 'stylelint', 'biome', 'commitlint', 'husky', 'graphql', 'apollo',
    'urql', 'relay', 'trpc', 'grpc', 'protobuf', 'socket.io', 'sockjs', 'ws', 'pusher', 'ably',
    'stomp', 'mqtt', 'amqp', 'node', 'express', 'koa', 'fastify', 'hapi', 'nestjs', 'adonisjs',
    'hono', 'elysia', 'feathers', 'sails', 'loopback', 'strapi', 'directus', 'payload', 'keystone',
    'meteor', 'deno', 'bun', 'django', 'flask', 'fastapi', 'starlette', 'tornado', 'sanic',
    'aiohttp', 'pyramid', 'bottle', 'falcon', 'litestar', 'spring', 'spring-boot', 'hibernate',
    'quarkus', 'micronaut', 'vertx', 'laravel', 'symfony', 'codeigniter', 'cakephp', 'yii', 'slim',
    'lumen', 'rails', 'sinatra', 'hanami', 'aspnet', 'aspnetcore', 'dotnet', 'wordpress', 'drupal',
    'joomla', 'magento', 'prestashop', 'opencart', 'mysql', 'mysql2', 'mariadb', 'pg', 'postgres',
    'postgresql', 'mongodb', 'mongoose', 'redis', 'ioredis', 'sqlite', 'sqlite3', 'better-sqlite3',
    'sequelize', 'typeorm', 'prisma', 'drizzle-orm', 'knex', 'objection', 'mikro-orm', 'bookshelf',
    'waterline', 'dynamodb', 'couchdb', 'pouchdb', 'cassandra', 'neo4j', 'elasticsearch',
    'opensearch', 'influxdb', 'clickhouse', 'realm', 'leveldb', 'rocksdb', 'auth0', 'firebase',
    'supabase', 'keycloak', 'passport', 'next-auth', 'authjs', 'lucia', 'clerk', 'jsonwebtoken',
    'jose', 'bcrypt', 'bcryptjs', 'argon2', 'crypto-js', 'node-forge', 'helmet', 'csrf', 'csurf',
    'express-rate-limit', 'aws-sdk', 'aws-amplify', 'firebase-admin', 'cloudinary', 'vercel',
    'netlify', 'serverless', 'sst', 'pulumi', 'terraform', 'docker', 'kubernetes', 'helm', 'consul',
    'vault', 'prometheus', 'grafana', 'sentry', 'datadog', 'newrelic', 'opentelemetry', 'bugsnag',
    'rollbar', 'logrocket', 'fullstory', 'posthog', 'mixpanel', 'amplitude', 'segment',
    'google-analytics', 'gtag', 'matomo', 'hotjar', 'stripe', 'paypal', 'braintree', 'adyen',
    'square', 'razorpay', 'woocommerce', 'shopify', 'hls.js', 'm3u8-parser', 'mpd-parser',
    'dash.js', 'shaka-player', 'video.js', 'plyr', 'jwplayer', 'clappr', 'flv.js', 'mpegts.js',
    'mux.js', 'hls-parser', 'ffmpeg', 'pdf.js', 'pdf-lib', 'jspdf', 'pizzip', 'jszip', 'archiver',
    'sharp', 'jimp', 'canvas', 'xlsx', 'exceljs', 'papaparse', 'csv-parse', 'fast-xml-parser',
    'xml2js', 'cheerio', 'jsdom', 'core-js', 'regenerator-runtime', 'tslib', 'whatwg-url', 'undici',
    'form-data', 'formidable', 'multer', 'compression', 'cors', 'body-parser', 'dotenv',
    'cross-env', 'chalk', 'commander', 'yargs', 'inquirer', 'debug', 'pino', 'winston', 'morgan',
    'express-validator', 'ajv', 'joi', 'zod', 'yup', 'class-validator', 'class-transformer',
    'kurkle/color', 'chartjs-plugin-zoom', 'chartjs-plugin-datalabels', 'chartjs-adapter-date-fns',
    'chartjs-adapter-moment', 'corepack', 'npm', 'pnpm', 'yarn',
)

def _tech_id(name: str) -> str: return name.replace("/", "_").replace("@", "").replace(".", "_")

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

# ═══════════════════════ technology version engine ═══════════════════════ Older builds c

# A semver-ish token: 1, 1.2, 1.2.3, 1.2.3-rc.1, 1.2.3+build, 20.9.0-alpine
_VERSION_BODY = r"\d+(?:\.\d+){0,3}(?:[\-+][A-Za-z0-9][A-Za-z0-9.\-+]*)?"

# Package/technology name characters: @scope/name, name.js, name-x, name_x
_NAME_BODY = r"@?[A-Za-z][\w.\-]*(?:/[\w.\-]+)?"

# Ordered: the first shape that consumes a region wins, so output stays deterministic and
_TECH_SHAPES: tuple[tuple[str, re_Pattern[str]], ...] = (
    # "name": "1.2.3" / "@scope/name": "~1.2.3" / name = "1.2.3"
    ("manifest", re_compile(
        rf"""(?<![A-Za-z0-9_.\-])"""
        rf"""["']?({_NAME_BODY})["']?\s*[:=]\s*"""
        rf"""["'][~^=<>v\s]*({_VERSION_BODY})["']"""
    )),
    # node_modules/name": {
    ("lockfile", re_compile(
        rf"""["'](?:node_modules/)({_NAME_BODY})["']\s*:\s*\{{"""
        rf"""[^}}]{{0,400}}?"version"\s*:\s*"({_VERSION_BODY})"""
    )),
    # name@1.2.3 (npm install line, CDN, scoped package) A preceding "/" is allowed so CDN pat
    ("at", re_compile(
        rf"""(?<![A-Za-z0-9_.\-@])({_NAME_BODY})@({_VERSION_BODY})"""
    )),
    # name/1.2.3 and name/v1.2.3 (CDN and versioned directories)
    ("slash", re_compile(
        rf"""(?<![A-Za-z0-9_.\-])({_NAME_BODY})/v?({_VERSION_BODY})(?=[/\s"'?#]|$)"""
    )),
    # name-1.2.3.min.js (vendored asset filenames)
    ("filename", re_compile(
        rf"""(?<![A-Za-z0-9_.\-])([A-Za-z][\w.\-]*?)[-_]v?({_VERSION_BODY})"""
        rf"""\.(?:min\.)?(?:js|css|mjs|map)\b"""
    )),
    # ver=6.4.2 / v=3.6.0 / version=1.2.3 (asset query strings)
    ("query", re_compile(
        rf"""[?&](?:ver|version|v|rev)="?({_VERSION_BODY})"""
    )),
    # Server: nginx/1.24.0 / X-Powered-By: PHP/8.2.1 / nginx 1.24.0 The name is bounded and th
    ("header", re_compile(
        rf"""(?<![\w/\-])([A-Za-z][\w.\-]{{1,30}})[/ ]({_VERSION_BODY})"""
        rf"""(?![\w.\-])"""
    )),
    # "WordPress 6.4.2" / "Django 4.2" inside a content/description value
    ("inline", re_compile(
        rf"""(?<![\w.\-/])([A-Za-z][\w.\-]{{1,30}})\s+(?:version\s+)?v?({_VERSION_BODY})"""
        rf"""(?![\w.\-])"""
    )),
    # name (1.2.3) — Gemfile.lock, pip freeze in parens, apt listings
    ("paren", re_compile(
        rf"""(?<![A-Za-z0-9_.\-])({_NAME_BODY})\s*\(({_VERSION_BODY})\)"""
    )),
    # A minifier keeps "<id>.version" as a property access, and in React bundles that is the o
    ("version_prop", re_compile(
        rf"""(?<![A-Za-z0-9_$])"""
        rf"""(?:[\w$]{{1,3}}\.version|react.{0,20}?version|reconcilerversion"""
        rf"""|(?:[A-Za-z][\w$]{{2,30}}version))"""
        rf"""\s*[=:]\s*["']?({_VERSION_BODY})"""
    )),
    # FROM node:20.9.0-alpine / image: postgres:16.1
    ("image", re_compile(
        rf"""(?:FROM|image:)\s+({_NAME_BODY}):({_VERSION_BODY})"""
    )),
    # go.mod: require github.com/gin-gonic/gin v1.9.1 Anchored to a module path that starts wi
    ("gomod", re_compile(
        rf"""(?m)^(?:require\s+)?([a-z0-9][\w.\-]{{1,40}}\.[a-z]{{2,10}}/[\w.\-/]{{1,120}})\s+v({_VERSION_BODY})"""
    )),
    # requirements.txt: django==4.2.7 / flask>=2.3.0 / numpy~=1.26.0
    ("pip", re_compile(
        rf"""(?m)^({_NAME_BODY})\s*(?:==|>=|<=|~=|!=)\s*v?({_VERSION_BODY})\s*$"""
    )),
    # pom.xml / generic XML: <artifactId>x</artifactId>
    ("xml", re_compile(
        rf"""<artifactId>([\w.\-]+)</artifactId>\s*<version>([^<]{{1,40}})</version>"""
    )),
    # Versioned CDN URL: /npm/name@1.2.3/ or /ajax/libs/name/1.2.3/
    ("cdn", re_compile(
        rf"""(?:/npm/|/ajax/libs/|/gh/)(@?[\w.\-]+(?:/[\w.\-]+)?)@/v?({_VERSION_BODY})"""
        rf"""|(?:/npm/|/ajax/libs/|/gh/)(@?[\w.\-]+)/v?({_VERSION_BODY})/(?=[\w.\-]+\.)"""
    )),
    # yarn.lock / pnpm-lock: a header line then an indented version field
    ("yarn", re_compile(
        rf"""(?m)^"?({_NAME_BODY})@[\w.^~<>=*|\- ,]+"?\s*:?\s*$"""
        rf"""[\s\S]{{0,200}}?^\s+version\s+"?({_VERSION_BODY})"""
    )),
)

# Names the shapes above match constantly but which are never a technology version: units,
_TECH_NAME_STOPWORDS = frozenset({
    'at', 'http', 'https', 'www', 'utf', 'iso', 'rfc', 'sha', 'md5', 'px', 'em', 'rem', 'pt', 'vh',
    'vw', 'ms', 's', 'h', 'w', 'x', 'width', 'height', 'size', 'max', 'min', 'top', 'left', 'right',
    'border', 'margin', 'padding', 'radius', 'line', 'font', 'color', 'background', 'opacity', 'z',
    'index', 'flex', 'grid', 'gap', 'column', 'row', 'order', 'scale', 'rotate', 'translate',
    'duration', 'delay', 'step', 'frame', 'layer', 'level', 'phase', 'stage', 'page', 'section',
    'part', 'chapter', 'volume', 'issue', 'edition', 'step', 'try', 'round', 'pass', 'phase',
    'stage', 'iteration', 'km', 'cm', 'mm', 'kg', 'mg', 'gb', 'mb', 'kb', 'tb', 'hz', 'khz', 'mhz',
    'ghz', 'kw', 'mw', 'v', 'a', 'ma', 'ah', 'mah', 'dpi', 'ppi', 'fps', 'bpm', 'mph', 'kph', 'rpm',
    'db', 'ppm', 'ppb', 'mg', 'ml', 'cl', 'dl', 'l', 'oz', 'lb', 'ft', 'in', 'yd', 'mi', 'n', 'kn',
    'apt', 'app', 'apps', 'api', 'apis', 'www2', 'cdn', 'static', 'media', 'assets', 'img',
    'images', 'js', 'css', 'fonts', 'font', 'the', 'and', 'for', 'with', 'from', 'into', 'over',
    'under', 'per', 'via', 'using', 'based', 'see', 'also', 'more', 'less', 'than',
})

# Version tokens that are really dates, times or sizes
_FAKE_VERSION_RE = re_compile(
    r"^(?:"
    r"(?:19|20)\d{2}(?:[.\-]\d{1,2}){0,2}"          # 2024, 2024-01-15
    r"|\d{1,2}[.:]\d{2}(?::\d{2})?"                  # 10:30
    r"|\d+x\d+"                                      # 100x90
    r"|\d+(?:\.\d+)?(?:px|em|rem|pt|vh|vw|ms|s|h|w|%)"
    r")$",
    re_IGNORECASE,
)

# A strict software version: major.minor is mandatory, further numeric segments are option
_STRICT_VERSION_RE = re_compile(
    r"^v?\d{1,4}(?:\.\d{1,4}){1,3}"
    r"(?:[-+]?(?:alpha|beta|rc|next|canary|dev|preview|snapshot|nightly"
    r"|lts|stable|patch)[.\-]?[0-9a-f]*)*"
    r"(?:[-+]\d{6,8})?"
    r"(?:\+[A-Za-z0-9][\w.\-]*)?"
    # Container/Kubernetes image tags: 20.9.0-alpine, 16.1-bookworm-slim
    r"(?:-(?:alpine|slim|buster|bullseye|bookworm|trixie|jammy|noble"
    r"|focal|jessie|stretch|windowsservercore|nanoserver)[\w.\-]*)?"
    r"(?:\.(?:min|prod|dev|bundle))?$",
    re_IGNORECASE,
)

# Words that are CSS/SVG/JS attributes, Intl options or plain English
_NON_TECH_WORDS = frozenset({
    'cx', 'cy', 'rx', 'ry', 'dx', 'dy', 'x1', 'y1', 'x2', 'y2', 'stroke', 'strokewidth',
    'strokeopacity', 'strokelinecap', 'strokelinejoin', 'strokemiterlimit', 'strokewidth',
    'stddeviation', 'stopopacity', 'stopcolor', 'offset', 'fillopacity', 'fillrule', 'cliprule',
    'viewbox', 'preserveaspectratio', 'pathlength', 'gradientunits', 'patternunits', 'spreadmethod',
    'textlength', 'dominantbaseline', 'baselineshift', 'verticallayout', 'filterunits',
    'markerwidth', 'markerheight', 'refx', 'refy', 'm', 'l', 'h', 'c', 's', 'q', 't', 'a', 'z',
    'lineheight', 'letterspacing', 'wordspacing', 'flexbasis', 'flexgrow', 'flexshrink', 'contrast',
    'normal', 'relaxed', 'snug', 'default', 'initial', 'inherit', 'unset', 'revert', 'auto',
    'opacity', 'contrast', 'brightness', 'saturate', 'grayscale', 'invert', 'sepia', 'blur', 'hue',
    'rotate', 'translate', 'scale', 'skew', 'perspective', 'transform', 'transition', 'animation',
    'duration', 'delay', 'iteration', 'timing', 'easing', 'fillmode', 'playstate', 'direction',
    'wrap', 'align', 'justify', 'grow', 'shrink', 'basis', 'aspect', 'ratio', 'columns', 'rows',
    'gap', 'hour', 'minute', 'second', 'month', 'year', 'weekday', 'era', 'dayperiod', 'day',
    'week', 'timezone', 'timezonename', 'fractionalseconddigits', 'significantdigits',
    'minintegerdigits', 'minimumfractiondigits', 'maximumfractiondigits', 'notation',
    'compactdisplay', 'currencydisplay', 'unitsdisplay', 'currency', 'art', 'of', 'off', 'on', 'in',
    'at', 'to', 'by', 'up', 'down', 'try', 'hard', 'tryhard', 'blob', 'elements', 'element',
    'office', 'messages', 'message', 'admin', 'icons', 'icon', 'images', 'image', 'data', 'testid',
    'profile', 'header', 'container', 'sidebar', 'footer', 'modal', 'dialog', 'panel', 'button',
    'input', 'form', 'label', 'value', 'text', 'title', 'content', 'body', 'main', 'html', 'head',
    'script', 'style', 'link', 'meta', 'div', 'span', 've', 'wc', 'yo', 'yj', 'wo', 're', 'pr',
    'fr', 'er', 'or', 'ar', 'toprecision', 'slice', 'substr', 'substring', 'tofixed', 'charat',
    'indexof', 'lastindexof', 'replace', 'split', 'concat', 'trim', 'parseint', 'parsefloat',
    'isfinite', 'isnan', 'max', 'min', 'abs', 'round', 'floor', 'ceil', 'sqrt', 'pow', 'random',
    'now',
})

# A name ending in one of these is a property or a measurement, never a technology: "recon
_NON_TECH_NAME_SUFFIXES = (
    'version', 'versionstring', 'versionnumber', 'string', 'number', 'width', 'height', 'opacity',
    'deviation', 'precision', 'size', 'length', 'count', 'index', 'offset', 'padding', 'margin',
    'radius', 'spacing', 'position', 'duration', 'delay', 'timeout', 'interval', 'ratio', 'scale',
    'factor', 'angle', 'color', 'colour', 'background', 'border', 'shadow', 'weight', 'family',
    'style',
)

# File extensions that make "x.js" a filename rather than property access
_ASSET_NAME_SUFFIXES = frozenset({
    '.js', '.mjs', '.cjs', '.jsx', '.ts', '.tsx', '.css', '.scss', '.sass', '.less', '.map',
    '.json', '.min', '.svg', '.png', '.jpg', '.woff', '.woff2', '.ttf', '.html', '.htm', '.vue',
    '.svelte',
})

_TECH_CANONICAL_CACHE: dict[str, str] | None = None

def _tech_canonical_map() -> dict[str, str]:
    """Map a lowercased package/technology name to its canonical id.

    Built once from _TECHS plus aliases observed in real artefacts.
    """
    global _TECH_CANONICAL_CACHE
    if _TECH_CANONICAL_CACHE is not None: return _TECH_CANONICAL_CACHE
    canon: dict[str, str] = {}
    for tech in _TECHS: canon[tech.casefold()] = tech
    for alias, tech in _TECH_ALIASES.items(): canon[alias.casefold()] = tech
    _TECH_CANONICAL_CACHE = canon
    return canon

# Names that appear in the wild but differ from the package name used in _TECHS
_TECH_ALIASES: dict[str, str] = {
    "nodejs": "node", "node.js": "node", "node": "node",
    "nginx": "nginx", "apache": "apache", "httpd": "apache",
    "iis": "iis", "microsoft-iis": "iis", "litespeed": "litespeed",
    "openresty": "openresty", "caddy": "caddy", "gunicorn": "gunicorn",
    "uvicorn": "uvicorn", "waitress": "waitress", "tomcat": "tomcat",
    "jetty": "jetty", "undertow": "undertow", "kestrel": "kestrel",
    "php": "php", "python": "python", "ruby": "ruby", "perl": "perl",
    "java": "java", "dotnet": "dotnet", "asp.net": "aspnet",
    "aspnet": "aspnet", "go": "go", "rustc": "rust", "rust": "rust",
    "deno": "deno", "bun": "bun", "electron": "electron",

    "wordpress": "wordpress", "wp": "wordpress",
    "drupal": "drupal", "joomla": "joomla", "typo3": "typo3",
    "ghost": "ghost", "shopify": "shopify", "magento": "magento",
    "prestashop": "prestashop", "opencart": "opencart",
    "woocommerce": "woocommerce", "wix": "wix", "squarespace": "squarespace",

    "react": "react", "reactjs": "react", "react-dom": "react-dom",
    "vue": "vue", "vuejs": "vue", "vue-router": "vue-router",
    "angular": "angular", "angularjs": "angular",
    "next": "next", "nextjs": "next", "nuxt": "nuxt", "nuxtjs": "nuxt",
    "svelte": "svelte", "sveltekit": "sveltekit", "@sveltejs/kit": "sveltekit",
    "astro": "astro", "remix": "remix", "gatsby": "gatsby",
    "ember": "ember", "backbone": "backbone", "jquery": "jquery",
    "jquery-ui": "jquery-ui", "bootstrap": "bootstrap",
    "tailwindcss": "tailwindcss", "tailwind": "tailwindcss",
    "lodash": "lodash", "underscore": "underscore", "moment": "moment",
    "dayjs": "dayjs", "axios": "axios", "three": "three",
    "d3": "d3", "chart.js": "chart.js", "chartjs": "chart.js",
    "leaflet": "leaflet", "mapbox-gl": "mapbox-gl", "swiper": "swiper",
    "swiperjs": "swiper", "alpinejs": "alpinejs", "htmx": "htmx",
    "htmx.org": "htmx", "stimulus": "stimulus", "turbo": "turbo",

    "laravel": "laravel", "laravel/framework": "laravel",
    "symfony": "symfony", "symfony/console": "symfony",
    "codeigniter": "codeigniter", "cakephp": "cakephp", "yii": "yii",
    "slim": "slim", "lumen": "lumen",
    "django": "django", "flask": "flask", "fastapi": "fastapi",
    "starlette": "starlette", "tornado": "tornado", "sanic": "sanic",
    "aiohttp": "aiohttp", "pyramid": "pyramid", "bottle": "bottle",
    "rails": "rails", "sinatra": "sinatra", "hanami": "hanami",
    "spring": "spring", "spring-boot": "spring-boot",
    "springframework": "spring", "hibernate": "hibernate",
    "quarkus": "quarkus", "micronaut": "micronaut", "vertx": "vertx",
    "struts": "struts", "jsf": "jsf", "wicket": "wicket",

    "mysql": "mysql", "mariadb": "mariadb", "postgresql": "postgresql",
    "postgres": "postgresql",
    # "pg" is the Ruby driver, not the server; only map it when the source is unambiguous (a b
    "pg": "pg",
    "mongodb": "mongodb", "mongo": "mongodb", "redis": "redis",
    "sqlite": "sqlite", "sqlite3": "sqlite3",
    "oracle": "oracle", "sqlserver": "sqlserver", "mssql": "sqlserver",
    "cassandra": "cassandra", "couchdb": "couchdb", "neo4j": "neo4j",
    "elasticsearch": "elasticsearch", "opensearch": "opensearch",
    "clickhouse": "clickhouse", "influxdb": "influxdb",

    "kubernetes": "kubernetes", "k8s": "kubernetes", "docker": "docker",
    "containerd": "containerd", "podman": "podman",
    "terraform": "terraform", "ansible": "ansible", "helm": "helm",
    "prometheus": "prometheus", "grafana": "grafana",
    "rabbitmq": "rabbitmq", "kafka": "kafka", "nginx-unit": "nginx-unit",

    ".net": "dotnet", "dotnet-core": "dotnet", "asp.net-core": "aspnet",

    "keycloak": "keycloak", "auth0": "auth0", "firebase": "firebase",
    "supabase": "supabase", "stripe": "stripe", "paypal": "paypal",
}

def _normalise_tech_name(name: str) -> str:
    """Strip packaging noise from a captured name."""
    value = name.strip().strip("'\"`")
    # A trailing ".min" comes from asset filenames: "jquery.min" -> "jquery"
    for suffix in (".min", ".minified", ".prod", ".dev", ".bundle"):
        if value.casefold().endswith(suffix): value = value[: -len(suffix)]
    return value

# Names that are structure, not technology: a JSON key, a schema field or a lockfile attri
_TECH_STRUCTURAL_NAMES = frozenset({
    'version', 'ver', 'v', 'rev', 'revision', 'release', 'build', 'style', 'script', 'src', 'href',
    'url', 'link', 'path', 'file', 'name', 'type', 'id', 'key', 'value', 'data', 'meta', 'content',
    'tag', 'label', 'title', 'text', 'body', 'head', 'html', 'mozilla', 'gecko', 'applewebkit',
    'webkit', 'khtml', 'chrome', 'safari', 'firefox', 'edge', 'opera', 'trident', 'msie',
    'compatible', 'windows', 'macintosh', 'linux', 'android', 'iphone', 'resolved', 'integrity',
    'license', 'author', 'homepage', 'main', 'module', 'types', 'exports', 'browser', 'engines',
    'peer', 'dependencies', 'devdependencies', 'optionaldependencies',
})

def _resolve_tech(name: str) -> str | None:
    """Map a captured name to a canonical technology, or None if unknown."""
    cleaned = _normalise_tech_name(name)
    if not cleaned: return None
    low = cleaned.casefold()
    canon = _tech_canonical_map()
    # A minified "<id>.version" ("r.version", "n.version") carries a real library version but
    if low.endswith(".version"):
        owner = low[: -len(".version")]
        if owner in canon: return canon[owner]
        return None
    if low.endswith("version") and low not in canon: return None
    if low in _NON_TECH_WORDS: return None
    if low in _TECH_NAME_STOPWORDS or low in _TECH_STRUCTURAL_NAMES: return None
    # The full name wins first: "laravel/framework" is a real package and must not be reduced
    if low in canon: return canon[low]
    # A CDN/registry prefix such as "npm/bootstrap" or "libs/jquery" is not part of the packag
    if "/" in cleaned and not cleaned.startswith("@"):
        tail = cleaned.rsplit("/", 1)[-1]
        if tail:
            tail_low = tail.casefold()
            if tail_low in canon: return canon[tail_low]
            if _plausible_tech_name(tail): return tail
    # "lodash-es" / "lodash.debounce" -> "lodash"
    base = low.split("/")[-1]
    for separator in ("-", ".", "_"):
        head = base.split(separator, 1)[0]
        if head in canon: return canon[head]
    # "@scope/name" -> "name"
    if "/" in low:
        tail = low.rsplit("/", 1)[-1]
        if tail in canon: return canon[tail]
    if base in canon: return canon[base]
    # Unknown but plausible package name: report it under its own id so new technologies are s
    if _plausible_tech_name(cleaned): return cleaned
    return None

def _plausible_tech_name(name: str) -> bool:
    low = name.casefold()
    if len(low) < 2 or len(low) > 40: return False
    if not any(ch.isalpha() for ch in low): return False
    if low.isdigit(): return False
    # Paths and URLs are not package names
    if any(ch in low for ch in ("\\", "://", "?", "=", "%")): return False
    if low in _TECH_NAME_STOPWORDS or low in _TECH_STRUCTURAL_NAMES: return False
    if low in _NON_TECH_WORDS: return False
    # A single letter or digit run is a minifier identifier, not a package
    if len(low) < 3 and not low.isalpha(): return False
    # Property access such as "e.size" or "m.slideheight" is code, and the segment after the d
    if "." in low:
        head, _, tail = low.rpartition(".")
        if tail in _NON_TECH_WORDS: return False
        if any(tail.endswith(suffix) for suffix in _NON_TECH_NAME_SUFFIXES): return False
        if tail in _TECH_STRUCTURAL_NAMES: return False
        # A real filename keeps its extension; property access does not
        if not any(low.endswith(ext) for ext in _ASSET_NAME_SUFFIXES): return False
    if any(low.endswith(suffix) for suffix in _NON_TECH_NAME_SUFFIXES): return False
    return True

def _version_is_plausible(version: str) -> bool:
    """Only a real software version passes.

    This is the main false-positive gate: minified bundles are full of
    "word 2-g", "word 8-bit", "word 59+j" and "word 2-digit" pairs, none of
    which is a version.
    """
    v = version.strip().strip("'\"`")
    if not v or not v[0].isdigit(): return False
    if _FAKE_VERSION_RE.match(v): return False
    # An IPv4 address also looks like a four-part version; it is reported by the ips category,
    try:
        ip_address(v)
        return False
    except ValueError:
        pass
    return bool(_STRICT_VERSION_RE.match(v))

def extract_technologies(content: str) -> list[Finding]:
    """Find every (technology, version) pair in the content, one per pair."""
    found: dict[str, str] = {}
    for shape, regex in _TECH_SHAPES:
        for match in regex.finditer(content):
            groups = match.groups()
            if shape == "query":
                # The query shape has no name of its own; the technology is whichever name precedes it on
                name = _name_before_offset(content, match.start())
                version = _normalise_version(groups[-1])
            elif shape == "cdn":
                # Two alternative group pairs: whichever matched wins
                name, version = ('', '')
                for index in range(0, len(groups) - 1, 2):
                    if groups[index]:
                        name = groups[index]
                        version = groups[index + 1] or ""
                        break
                name = _normalise_tech_name(name)
                version = _normalise_version(version)
            elif shape == "version_prop":
                # The captured text is the whole property expression; the library name, if any, is read fr
                expression = (groups[0] or "").casefold()
                version = _normalise_version(groups[-1])
                name = ""
                for candidate in ("reactdom", "react", "reconciler",
                                  "vue", "angular", "svelte", "jquery",
                                  "lodash", "moment", "dayjs", "axios"):
                    if candidate in expression:
                        name = candidate
                        break
                if not name:
                    # Bare "<id>.version": the version is real but the owner is unknown, so it is skipped inst
                    continue
            else:
                name = _normalise_tech_name(groups[0] or "")
                version = _normalise_version(groups[-1])
            if not name or not version or not _version_is_plausible(version): continue
            tech = _resolve_tech(name)
            if not tech: continue
            key = tech.casefold()
            # Keep the most specific version seen (longest, then first)
            if key not in found or len(version) > len(found[key]): found[key] = version
    return [
        Finding(
            category="technology",
            type=f"tech.{_tech_id(tech)}",
            value=f"{tech} {version}",
            file="",
            line=0,
            column=0,
        )
        for tech, version in found.items()
    ]

def _normalise_version(value: str) -> str:
    v = value.strip().strip("'\"`")
    v = v.lstrip("~^=<>vV").strip()
    # Trim a trailing punctuation run picked up from prose
    v = v.rstrip(".,;:)]}\\/")
    return v

# For "?ver=6.4.2" the entity is the last path segment or filename before it: /wp-content/
_TECH_BEFORE_QUERY_RE = re_compile(
    r"""(?:^|/)([A-Za-z][\w.\-]*?)/[^/\s"'?]*"""
    r"""|(?:^|/)([A-Za-z][\w.\-]*?)(?:\.min)?\.(?:js|css|mjs|map|json)["']?$"""
    r"""|(?:^|/)([A-Za-z][\w.\-]*?)/?$"""
)

def _name_before_offset(content: str, offset: int) -> str:
    """Recover the technology name for a bare "?ver=1.2.3" query string by
    walking back along the same URL path or filename."""
    window = content[max(0, offset - 240):offset]
    matches = list(_TECH_BEFORE_QUERY_RE.finditer(window))
    if not matches: return ""
    last = matches[-1]
    for group in last.groups():
        if group: return group
    return ""

def build_patterns() -> list[PatternSpec]:
    specs: list[PatternSpec] = []
    add = specs.append

    # ── tokens ──
    add(PatternSpec("tokens", "aws_access_key", re_compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"), validator=is_valid_token))
    add(PatternSpec("tokens", "aws_secret_key",
        re_compile(r"""(?i)aws_?secret_?access_?key["'`]?\s*[:=]\s*["'`]?([A-Za-z0-9/+=]{40,43})(?![A-Za-z0-9/+=])"""),
        validator=is_valid_token))
    add(PatternSpec("tokens", "aws_session_token",
        re_compile(r"""(?i)aws_?session_?token["'`]?\s*[:=]\s*["'`]?([A-Za-z0-9/+=]{100,})"""),
        validator=is_valid_token))
    add(PatternSpec("tokens", "gcp_api_key", re_compile(r"\b(AIza[0-9A-Za-z_\-]{35})\b"), validator=is_valid_token))
    add(PatternSpec("tokens", "gcp_service_account", re_compile(r'("type"\s*:\s*"service_account")')))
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
    add(PatternSpec("tokens", "stripe_webhook_secret",
        re_compile(r"\b(whsec_[A-Za-z0-9]{24,})"), validator=is_valid_token))
    add(PatternSpec("tokens", "openai_key",
        re_compile(r"\b(sk-(?:proj|ant|svcacct)-[A-Za-z0-9_\-]{20,})"),
        validator=is_valid_token))
    add(PatternSpec("tokens", "anthropic_key",
        re_compile(r"\b(sk-ant-[A-Za-z0-9_\-]{20,})"), validator=is_valid_token))
    add(PatternSpec("tokens", "huggingface_token",
        re_compile(r"\b(hf_[A-Za-z0-9]{30,})"), validator=is_valid_token))
    add(PatternSpec("tokens", "groq_key",
        re_compile(r"\b(gsk_[A-Za-z0-9]{40,})"), validator=is_valid_token))
    add(PatternSpec("tokens", "replicate_token",
        re_compile(r"\b(r8_[A-Za-z0-9]{30,})"), validator=is_valid_token))
    add(PatternSpec("tokens", "gemini_key", re_compile(r"\b(AIza[0-9A-Za-z_\-]{35})\b"), validator=is_valid_token))
    add(PatternSpec("tokens", "notion_token", re_compile(r"\b(secret_[A-Za-z0-9]{43})\b"), validator=is_valid_token))
    add(PatternSpec("tokens", "vercel_token",
        re_compile(r"\b(vercel_[A-Za-z0-9]{24,})\b"), validator=is_valid_token))
    add(PatternSpec("tokens", "sendgrid_key",
        re_compile(r"\b(SG\.[A-Za-z0-9_\-]{22,}\.[A-Za-z0-9_\-]{22,})"), validator=is_valid_token))
    add(PatternSpec("tokens", "twilio_key", re_compile(r"\b(SK[0-9a-fA-F]{32})\b"), validator=is_valid_token))
    add(PatternSpec("tokens", "mailgun_key", re_compile(r"\b(key-[0-9a-f]{32})\b"), validator=is_valid_token))
    add(PatternSpec("tokens", "npm_token", re_compile(r"\b(npm_[A-Za-z0-9]{36})\b"), validator=is_valid_token))
    add(PatternSpec("tokens", "pypi_token",
        re_compile(r"\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,})\b"), validator=is_valid_token))
    add(PatternSpec("tokens", "digitalocean_token", re_compile(r"\b(dop_v1_[a-f0-9]{64})\b"), validator=is_valid_token))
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
    # A credential passed as a query parameter is a leaked secret even when the surrounding UR
    add(PatternSpec("tokens", "secret_in_query",
        re_compile(
            r"""(?i)[?&](?:api[_-]?key|apikey|access[_-]?token|access[_-]?key|"""
            r"""secret|password|passwd|token|auth|key)=([A-Za-z0-9_\-./+=]{8,256})"""
        ), validator=is_valid_token))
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
    add(PatternSpec("private_keys", "certificate", re_compile(r"(-----BEGIN CERTIFICATE-----)")))

    # ── credentials ──
    add(PatternSpec("credentials", "url_credentials",
        # The user part is bounded and cannot contain ":" or "@"; the password part allows a liter
        re_compile(
            r"""(?i)\b[a-z][a-z0-9+.\-]{0,31}://"""
            r"""([^:@\s/'"]{1,128}):"""
            r"""([^@\s/'"]{1,128}(?:@[^@\s/'"]{1,128})*)@"""
        ),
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
    # Config files (YAML, .env, TOML, properties) usually leave the value unquoted, and the ke
    add(PatternSpec("credentials", "secret_unquoted",
        re_compile(
            r"""(?im)^[ \t]*(?:export[ \t]+)?"""
            r"""(?:[\w.\-]*[_.\-])?"""
            r"""(?:api[_-]?key|apikey|access[_-]?key|accesskey|"""
            r"""secret[_-]?key|secretkey|client[_-]?secret|clientsecret|"""
            r"""auth[_-]?token|access[_-]?token|accesstoken|"""
            r"""secret|token|credentials?)"""
            r"""[ \t]*[:=][ \t]*["']?([^\s"'`#,;(){}\[\]<>]{8,256})["']?[ \t]*$"""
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

    # ── usernames ── The optional lowercase prefix lets camelCase keys match: without it "cur
    add(PatternSpec("usernames", "username",
        re_compile(
            r"(?i)(?<![a-z])(?:[a-z]{2,20})?"
            r"(?:username|user_name|userid|user_id|user|login|account[_-]?name)"
            + _ASSIGN + r"""["'`]([^"'`\n\r]{2,128})["'`]"""
        ), validator=is_valid_username))
    add(PatternSpec("usernames", "username_unquoted",
        re_compile(
            r"""(?im)^[ \t]*(?:export[ \t]+)?"""
            r"""(?:[a-z]{2,20})?"""
            r"""(?:username|user_name|userid|user_id|user|login)\b[ \t]*[:=][ \t]*([^\s"'`#,;(){}\[\]<>.,]{2,128})"""
        ), validator=is_valid_plain_username))

    # ── emails / phones ──
    add(PatternSpec("emails", "email",
        re_compile(
            r"""(?<![\w.+-])([A-Za-z0-9][A-Za-z0-9._%+\-]{0,63}@"""
            r"""[A-Za-z0-9][A-Za-z0-9.\-]{0,253}\.[A-Za-z]{2,24})(?![\w.+-])"""
        ), validator=is_valid_email))
    add(PatternSpec("phone_numbers", "iranian_mobile",
        # Persian (U+06F0), Arabic-Indic (U+0660) and fullwidth (U+FF10) digits are all typed by r
        re_compile(
            r"""(?<!\d)((?:[+＋]?(?:98|۹۸|٩٨|９８)|[0۰٠０])[9۹٩９]\d{9})(?!\d)"""
        ), validator=is_valid_phone))
    add(PatternSpec("phone_numbers", "international_phone",
        re_compile(
            r"""(?<![\d+])(\+\d{1,3}[ \t\-]?\d{2,4}[ \t\-]?\d{3,4}[ \t\-]?\d{3,4})(?!\d)"""
        ), validator=is_valid_phone))

    # ── ip addresses ──
    add(PatternSpec("ips", "ipv4",
        re_compile(
            r"""(?<![\w.])((?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}"""
            r"""(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d))(?!\d|\.\d|\w)"""
        ), validator=is_valid_ip))
    add(PatternSpec("ips", "ipv6",
        # A bare "::" is the C++/Rust scope operator and PEP 604 syntax, so at least one hextet is
        re_compile(
            r"""(?<![:\w])((?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}"""
            r"""|(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}"""
            r"""|(?:[0-9a-fA-F]{1,4}:){1,5}(?::[0-9a-fA-F]{1,4}){1,2}"""
            r"""|(?:[0-9a-fA-F]{1,4}:){1,4}(?::[0-9a-fA-F]{1,4}){1,3}"""
            r"""|(?:[0-9a-fA-F]{1,4}:){1,3}(?::[0-9a-fA-F]{1,4}){1,4}"""
            r"""|(?:[0-9a-fA-F]{1,4}:){1,2}(?::[0-9a-fA-F]{1,4}){1,5}"""
            r"""|[0-9a-fA-F]{1,4}:(?::[0-9a-fA-F]{1,4}){1,6}"""
            r"""|::[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4}){0,6})"""
            r"""(?![:\w]|\.\d)"""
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
            re_IGNORECASE), validator=is_valid_file_reference))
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
    # $.get / $.getJSON / $.post — verb defines the method
    add(PatternSpec("api_endpoints_complete", "endpoint_jquery_get",
        re_compile(r"""\$\.get\s*\(\s*[`'"]([^`'"]+)[`'"]"""),
        capture_groups=(1,), default_method="GET"))
    add(PatternSpec("api_endpoints_complete", "endpoint_jquery_getjson",
        re_compile(r"""\$\.getJSON\s*\(\s*[`'"]([^`'"]+)[`'"]"""),
        capture_groups=(1,), default_method="GET"))
    add(PatternSpec("api_endpoints_complete", "endpoint_jquery_post",
        re_compile(r"""\$\.post\s*\(\s*[`'"]([^`'"]+)[`'"]"""),
        capture_groups=(1,), default_method="POST"))
    # $.ajax({url, method}) — order-independent, method optional (GET)
    add(PatternSpec("api_endpoints_complete", "endpoint_jquery_ajax_object",
        re_compile(
            r"""\$\.ajax\s*\(\s*\{"""
            r"""(?=[^}]*?url\s*:\s*[`'"]([^`'"]+)[`'"])"""
            r"""(?=[^}]*?method\s*:\s*[`'"](\w+)[`'"])?"""
        ), capture_groups=(1,), method_group=2, default_method="GET"))
    # $.ajax('url', {method}) — settings on second argument
    add(PatternSpec("api_endpoints_complete", "endpoint_jquery_ajax_url_settings",
        re_compile(
            r"""\$\.ajax\s*\(\s*[`'"]([^`'"]+)[`'"]\s*,\s*\{"""
            r"""(?=[^}]*?method\s*:\s*[`'"](\w+)[`'"])"""
        ), capture_groups=(1,), method_group=2))
    # $.ajax('url') or $.ajax('url', {settings without method}) — GET default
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
        ), validator=is_api_like_path))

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
    add(PatternSpec("errors", "java_stack_frame", re_compile(r"""\bat\s+([\w$.]+\.(?:[\w$]+)\([\w$]+\.java:\d+\))""")))
    add(PatternSpec("errors", "go_panic", re_compile(r"""^panic:\s+(.+)$""", re_MULTILINE)))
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

    # ── technology names and versions ── Handled by the generic engine (extract_technologies)
    add(PatternSpec(
        "technology",
        "tech.banner",
        re_compile(
            r"""(?is)/\*{1,2}[!]?"""
            r"""(?:(?!\*/)[\s\S]){0,600}?"""
            r"""\*?\s*(?:@name\s+(@?[\w][\w@./-]*\s+@version\s+\d[\w.+-]*)"""
            r"""|(?:@license\s+)?(@?[A-Za-z][\w@./-]*\s+v?\d+\.\d+(?:\.\d+)*(?:[\w.+-]*)))"""
            r"""\s*(?:\||\*/|$)"""
        ),
        capture_groups=(1, 2),
    ))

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
    add(PatternSpec("infrastructure", "dockerfile_from", re_compile(r"""(?m)^FROM\s+([\w./:\-@]+)(?:\s+AS\s+\w+)?""")))
    add(PatternSpec("infrastructure", "docker_compose_image", re_compile(r"""(?m)^\s*image:\s*([\w./:\-@]+)""")))
    add(PatternSpec("infrastructure", "aws_arn", re_compile(r"\b(arn:aws[\w\-]*:[\w\-]+:[\w\-]*:\d*:[\w\-/.]+)")))
    add(PatternSpec("infrastructure", "k8s_kind",
        re_compile(
            r"""(?m)^(kind:\s+(?:Pod|Service|Deployment|StatefulSet|"""
            r"""DaemonSet|ConfigMap|Secret|Ingress|Job|CronJob|Namespace|"""
            r"""PersistentVolume|PersistentVolumeClaim|ServiceAccount|"""
            r"""Role|RoleBinding|ClusterRole|ClusterRoleBinding))"""
        )))
    add(PatternSpec("infrastructure", "k8s_api_version", re_compile(r"""(?m)^(apiVersion:\s+[\w./]+)""")))

    # ── environment variables, browser storage ──
    add(PatternSpec("env_vars", "sensitive_env_var",
        re_compile(
            r"""(?i)\b(?:process\.env\.|process\.env\[['"]|os\.environ(?:\.get)?\s*\(\s*['"]"""
            r"""|os\.environ\[['"]|ENV\[['"]|getenv\s*\(\s*['"])([A-Z_][A-Z0-9_]{3,})"""
        ), validator=is_sensitive_env_name))
    # A storage key alone is not a finding: "code", "reload" and "media-list-view" are ordinar
    add(PatternSpec("storage", "local_storage_key",
        re_compile(r"""localStorage\.setItem\s*\(\s*['"`]([^'"`]+)['"`]"""),
        validator=is_sensitive_storage_key))
    add(PatternSpec("storage", "session_storage_key",
        re_compile(r"""sessionStorage\.setItem\s*\(\s*['"`]([^'"`]+)['"`]"""),
        validator=is_sensitive_storage_key))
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

# helpers

def parse_size(raw: str) -> int:
    r = raw.strip().upper()
    if not r: raise ArgumentTypeError("empty size value")
    units = {"B": 1, "KB": 1024, "MB": 1024 ** 2, "GB": 1024 ** 3, "TB": 1024 ** 4}
    for unit in ("TB", "GB", "MB", "KB", "B"):
        if r.endswith(unit):
            try:
                value = float(r[: -len(unit)].strip())
            except ValueError:
                raise ArgumentTypeError(f"invalid size: {raw}")
            if value < 0: raise ArgumentTypeError(f"negative size: {raw}")
            return int(value * units[unit])
    try:
        return int(r)
    except ValueError:
        raise ArgumentTypeError(f"invalid size: {raw}")

def fmt_size(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB": return f"{int(n)} B" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024.0
    return f"{n:.1f} TB"

def make_preview(content: str, start: int, end: int, context: int = 30) -> str:
    s = max(0, start - context)
    e = min(len(content), end + context)
    piece = " ".join(content[s:e].split())
    return piece if len(piece) <= 200 else piece[:197] + "..."

def parse_comma_list(raw: str | None) -> list[str]:
    if not raw: return []
    return [item.strip() for item in raw.split(",") if item.strip()]

def file_ext(path: Path) -> str:
    name = path.name.lower()
    # Handle multi-part extensions like .env.local, .env.production, .gitignore
    if name.startswith(".env."): return ".env"
    if name.startswith("."):
        # For dotfiles, return the full suffix including all parts after first dot e.g., ".env.loc
        return name
    return path.suffix.lower()

def detect_kind(path: Path) -> str:
    ext = file_ext(path)
    if ext in PDF_EXTENSIONS: return "pdf"
    if ext in OFFICE_EXTENSIONS: return "office"
    if ext in IMAGE_EXTENSIONS: return "image"
    if ext in ARCHIVE_EXTENSIONS: return "archive"
    if ext in TEXT_EXTENSIONS: return "text"
    try:
        with path.open("rb") as fh: head = fh.read(4096)
    except OSError:
        return "unknown"
    if not head: return "text"
    if head.startswith(b"%PDF-"): return "pdf"
    if head.startswith(IMAGE_MAGIC): return "image"
    if _is_bmp(head) or _is_iff_image(head): return "image"
    if head[:4] == _WEBP_RIFF and head[8:12] == _WEBP_BRAND: return "image"
    if head[4:8] == _HEIF_BOX and head[8:12] in _HEIF_BRANDS: return "image"
    if head.startswith((b"\xef\xbb\xbf", b"\xff\xfe", b"\xfe\xff")): return "text"
    if b"\x00" in head: return "binary"
    return "text"

def read_text(path: Path) -> str:
    raw = path.read_bytes()
    if raw.startswith(b"\xef\xbb\xbf"): return raw[3:].decode("utf-8", errors="replace")
    if raw.startswith(b"\xff\xfe"): return raw[2:].decode("utf-16-le", errors="replace")
    if raw.startswith(b"\xfe\xff"): return raw[2:].decode("utf-16-be", errors="replace")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        try:
            return raw.decode("cp1252")
        except UnicodeDecodeError:
            return raw.decode("latin-1", errors="replace")

def extract_printable_strings(data: bytes) -> str:
    """Return printable runs joined by newlines.

    Offsets are lost, so callers report binary hits without a line number
    instead of a misleading "line 1".
    """
    parts: list[str] = []
    for match in PRINTABLE_RE.finditer(data): parts.append(match.group().decode("utf-8", errors="ignore"))
    return "\n".join(parts)

def is_sensitive_meta_key(key: str, include_noise: bool = False) -> bool:
    """
    Detect sensitive metadata keys across EXIF, IPTC, XMP,
    PDF, Office and common system metadata formats.
    """

    low = str(key).casefold().strip()

    # Normalize separators and formatting differences
    normalized = "".join(ch for ch in low if ch.isalnum())

    if not include_noise and normalized in META_LOW_VALUE: return False

    if normalized in SENSITIVE_META_KEYS: return True

    # Handle GPS keys with different namespace representations: GPS.Latitude, GPSLatitude, GPS
    if normalized.startswith("gps"):

        if "version" in normalized: return False

        gps_fields = (
            'latitude', 'latituderef', 'longitude', 'longituderef', 'altitude', 'altituderef',
            'datestamp', 'timestamp', 'speed', 'speedref', 'track', 'trackref', 'imgdirection',
            'imgdirectionref', 'destlatitude', 'destlatituderef', 'destlongitude',
            'destlongituderef', 'destbearing', 'destbearingref', 'destdistance', 'destdistanceref',
            'processingmethod', 'areainformation', 'mapdatum', 'measuremode', 'status',
            'differential', 'hpositioningerror',
        )

        return any(normalized.endswith(field) for field in gps_fields)

    return False

def extract_pdf(path: Path) -> tuple[str, dict[str, str]]:
    if not _HAS_PYPDF: return "", {}
    reader = _PdfReader(str(path))
    if reader.is_encrypted:
        try:
            opened = reader.decrypt("")
        except Exception:
            opened = 0
        if not opened: raise ValueError("encrypted PDF")
    parts: list[str] = []
    for page in reader.pages:
        try:
            parts.append(page.extract_text() or "")
        except Exception:
            pass
        # Link annotations carry URLs that are absent from the page text
        try:
            for ref in page.get("/Annots") or []:
                action = ref.get_object().get("/A")
                if action is not None:
                    uri = action.get_object().get("/URI")
                    if uri: parts.append(str(uri))
        except Exception:
            pass
    try:
        for name, fld in (reader.get_fields() or {}).items():
            value = getattr(fld, "value", None)
            if value: parts.append(f"{name}: {value}")
    except Exception:
        pass
    meta: dict[str, str] = {}
    try:
        for k, v in (reader.metadata or {}).items():
            if v: meta[str(k).lstrip("/")] = str(v)[:4096]
    except Exception:
        pass
    return "\n".join(parts), meta

_META_SKIP = frozenset({
    'MakerNote', 'PrintImageMatching', 'ExifOffset', 'GPSInfo', 'InteroperabilityOffset',
    'ComponentsConfiguration', 'ExifVersion', 'FlashPixVersion', 'StripOffsets', 'StripByteCounts',
    'RowsPerStrip', 'TileOffsets', 'TileByteCounts', 'JPEGInterchangeFormat',
    'JPEGInterchangeFormatLength', 'XResolution', 'YResolution', 'ResolutionUnit',
    'YCbCrSubSampling', 'YCbCrPositioning', 'PlanarConfiguration', 'BitsPerSample',
    'SamplesPerPixel', 'Compression', 'PhotometricInterpretation',
})

_INFO_SKIP = frozenset({
    'exif', 'icc_profile', 'transparency', 'dpi', 'gamma', 'chromaticity', 'srgb', 'background',
    'progressive', 'progression', 'jfif', 'jfif_version', 'jfif_unit', 'jfif_density', 'adobe',
    'adobe_transform', 'duration', 'loop', 'disposal', 'blend', 'interlace', 'bits', 'aspect',
    'tile',
})

def _fmt_number(value: Any) -> str | None:
    """Render int/float/IFDRational as decimal; None for str/bool/others."""
    if isinstance(value, (bool, str)): return None
    try:
        return f"{float(value):g}"
    except (TypeError, ValueError):
        return None

def _meta_text(value: Any, *, key: str = "") -> str:
    if isinstance(value, bytes): return value.decode("utf-8", errors="ignore").replace("\x00", "").strip()[:4096]

    # GPS coordinates: (deg, min, sec) rationals -> DMS string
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
    if num is not None: return num
    return str(value).replace("\x00", "").strip()[:4096]

def extract_image_exif(path: Path) -> dict[str, str]:
    """Return EXIF, GPS and embedded text-chunk metadata. Pixels are never read."""
    if not _HAS_PIL: return {}
    result: dict[str, str] = {}
    with _PILImage.open(path) as img:
        exif = img.getexif()
        for tag_id, value in exif.items():
            name = _PILExifTags.TAGS.get(tag_id, str(tag_id))
            if name not in _META_SKIP: result[name] = _meta_text(value, key=name)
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
            if key in _INFO_SKIP or not isinstance(value, (str, bytes)): continue
            result[str(key)] = _meta_text(value, key=str(key))
    return result

OFFICE_META_RE = re_compile(
    r"<(?:[\w\-]+:)?([\w\-]+)(?:\s[^>]*)?>([^<]{1,512})</(?:[\w\-]+:)?\1>"
)
OFFICE_TAG_RE = re_compile(r"<[^>]+>")

OFFICE_META_FILES = frozenset({'docprops/core.xml', 'docprops/app.xml', 'docprops/custom.xml', 'meta.xml', })

def extract_office(path: Path) -> tuple[str, dict[str, str]]:
    """Read text and document properties from OOXML/ODF packages (zip of xml)."""
    parts: list[str] = []
    meta: dict[str, str] = {}
    total = 0
    try:
        with ZipFile(path) as zf:
            for info in zf.infolist():
                name = info.filename.lower()
                if info.is_dir() or info.file_size > MAX_OFFICE_ENTRY: continue
                if not name.endswith((".xml", ".rels")): continue
                total += info.file_size
                if total > MAX_OFFICE_TOTAL: break
                xml = zf.read(info).decode("utf-8", errors="replace")
                if name in OFFICE_META_FILES:
                    for m in OFFICE_META_RE.finditer(xml): meta[m.group(1)] = m.group(2).strip()
                elif name.endswith(".rels"):
                    parts.append(xml)
                else:
                    parts.append(OFFICE_TAG_RE.sub(" ", xml))
    except BadZipFile:
        # Legacy OLE2 formats (.doc, .xls, .ppt) and RTF are not zip packages
        parts.append(extract_printable_strings(path.read_bytes()))
    return "\n".join(parts), meta

# scanning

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
    if value is None: value = match.group(0).strip()
    if spec.type == "http_url":
        value = value.rstrip(".,:;)]}'\"`")
    # Dynamic URL/endpoint templates are code, not concrete secrets
    if value and spec.category in ("urls", "api_endpoints_complete",
                                   "api_endpoints_partial"):
        if "${" in value or "{{" in value: return None
    if value and (spec.method_group or spec.default_method):
        method: str | None = None
        if spec.method_group:
            try:
                method = match.group(spec.method_group)
            except (IndexError, ValueError):
                method = None
        method = method or spec.default_method
        if method: value = f"{method.upper()} {value}"
    return value or None

def build_line_index(text: str) -> list[int]:
    starts = [0]
    pos = text.find("\n")
    while pos != -1:
        starts.append(pos + 1)
        pos = text.find("\n", pos + 1)
    return starts

def line_col(starts: list[int], pos: int) -> tuple[int, int]:
    # Binary search keeps line lookup O(log n) on very large bundles
    idx = bisect_right(starts, pos) - 1
    return idx + 1, pos - starts[idx] + 1

# ── technology scanning ── Version extraction runs once per document through extract_tech

_TECH_ENGINE_TYPES = frozenset({'tech.banner', 'tech.generator_meta', })

def scan_content(
    content: str,
    file_path: str,
    patterns: list[PatternSpec],
    excluded_patterns: tuple[re_Pattern[str], ...],
    source: str = "content",
    fixed_line: int = 0,
    include_technologies: bool = True,
) -> list[Finding]:
    findings: list[Finding] = []
    starts = None if fixed_line else build_line_index(content)
    for spec in patterns:
        for match in spec.regex.finditer(content):
            value = extract_match_value(match, spec)
            if not value: continue
            if spec.validator and not spec.validator(value): continue
            if any(pat.search(value) for pat in excluded_patterns): continue
            if starts is None:
                line_no, col = fixed_line, 0
            else:
                line_no, col = line_col(starts, match.start())
                if spec.type in _COMMENT_FILTER_TYPES:
                    line_prefix = content[starts[line_no - 1]:match.start()]
                    if _COMMENT_PREFIX_RE.match(line_prefix): continue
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
    if include_technologies and "technology" not in _excluded_categories_of(patterns):
        for tech_finding in extract_technologies(content):
            tech_finding.file = file_path
            tech_finding.source = source
            findings.append(tech_finding)
    return _dedupe_findings(findings)

def _excluded_categories_of(patterns: list[PatternSpec]) -> frozenset[str]:
    """The active pattern list already has excluded categories removed, so a
    category missing from it is excluded for this run."""
    present = {spec.category for spec in patterns}
    return ALL_CATEGORIES - present

# A secret that appears once is often matched by several patterns: an "apiKey = ..." line
_GENERIC_TYPES = frozenset({
    'env_secret', 'generic_api_key', 'password_unquoted', 'commented_secret', 'connection_string',
    'secret_unquoted',
})

def _dedupe_findings(findings: list[Finding]) -> list[Finding]:
    if len(findings) < 2: return findings
    best: dict[tuple[str, str, int, int], Finding] = {}
    order: list[tuple[str, str, int, int]] = []
    for finding in findings:
        key = (finding.category, finding.value, finding.line, finding.column)
        current = best.get(key)
        if current is None:
            best[key] = finding
            order.append(key)
        elif current.type in _GENERIC_TYPES and finding.type not in _GENERIC_TYPES:
            best[key] = finding
    return [best[key] for key in order]

def scan_file(
    path: Path,
    patterns: list[PatternSpec],
    excluded_categories: frozenset[str],
    excluded_patterns: tuple[re_Pattern[str], ...],
    metadata_noise: bool = False,
) -> FileResult:
    start = time_perf_counter()

    def elapsed() -> float: return (time_perf_counter() - start) * 1000

    try:
        size = path.stat().st_size
    except OSError as exc:
        return FileResult(str(path), 0, "unknown", [], [f"stat: {exc}"], elapsed(), len(patterns), "stat_error")
    try:
        kind = detect_kind(path)
    except Exception as exc:
        return FileResult(str(path), size, "unknown", [], [f"detect: {exc}"], elapsed(), len(patterns), "detect_error")
    if kind == "archive":
        return FileResult(str(path), size, kind, [], [], elapsed(), 0, "archive_skipped")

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

    if content: findings.extend(scan_content(content, str(path), patterns, excluded_patterns))

    # Binary content was rebuilt from printable runs, so offsets no longer map to the original
    if kind == "binary":
        for finding in findings:
            finding.line = -1
            finding.column = 0

    for key, val in metadata.items():

        value_text = str(val).strip()

        if not value_text: continue

        # Scan metadata values using normal detection patterns
        findings.extend(scan_content(
            f"{key}: {value_text}",
            str(path),
            patterns,
            excluded_patterns,
            source=f"metadata.{kind}",
            fixed_line=-1,
        ))

        # Report identifying metadata keys directly
        if (
            "metadata" not in excluded_categories
            and is_sensitive_meta_key(key, include_noise=metadata_noise)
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
    if scan_all: return True
    ext = file_ext(path)
    if explicit_exts: return ext in explicit_exts
    return ext == ".js"

def collect_files(
    root: Path,
    explicit_exts: tuple[str, ...],
    scan_all: bool,
    recursive: bool,
    use_default_excludes: bool,
) -> list[Path]:
    # A file named with -p is scanned regardless of --ext/--all: the user pointed at it explic
    if root.is_file(): return [root]
    if not root.is_dir(): return []
    result: list[Path] = []
    if recursive:
        for dirpath, dirnames, filenames in os_walk(str(root), followlinks=False):
            if use_default_excludes: dirnames[:] = [d for d in dirnames if d not in DEFAULT_EXCLUDES]
            for name in filenames:
                p = Path(dirpath) / name
                if matches_ext(p, explicit_exts, scan_all): result.append(p)
    else:
        try:
            for entry in root.iterdir():
                try:
                    if entry.is_file() and matches_ext(entry, explicit_exts, scan_all): result.append(entry)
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
                for chunk in iter(lambda: fh.read(1 << 20), b""): h.update(chunk)
            cached = h.hexdigest()
            self._digests[path] = cached
        return cached

    def check(self, path: Path, size: int) -> Path | None:
        if not self.enabled: return None
        peers = self._by_size.setdefault(size, [])
        try:
            if peers:
                digest = self._digest(path)
                for other in peers:
                    if self._digest(other) == digest: return other
        except OSError:
            pass
        peers.append(path)
        return None

# reporting

_TRAILING_SLASH_CATEGORIES = frozenset({
    'paths_internal', 'api_endpoints_complete', 'api_endpoints_partial', 'paths_system',
})

def _canonical_value(category: str, value: str) -> str:
    """"/apps" and "/apps/" describe the same route, as do
    "GET /api/apps" and "GET /api/apps/" — collapse them to one form."""
    if category not in _TRAILING_SLASH_CATEGORIES: return value
    if value.endswith("/") and len(value) > 1:
        trimmed = value.rstrip("/")
        # Keep the root and the scheme separator intact
        if trimmed and not trimmed.endswith("://") and trimmed not in ("", "/"): return trimmed
    return value

def aggregate_findings(findings: list[Finding]) -> list[dict[str, Any]]:
    """Merge findings into unique values; one value is reported only once."""
    order = {name: i for i, name in enumerate(CATEGORY_ORDER)}
    grouped: dict[tuple[str, str], dict[str, Any]] = {}
    for f in findings:
        value = _canonical_value(f.category, f.value)
        key = (value, f.type if f.category == "technology" else "")
        bucket = grouped.get(key)
        if bucket is None:
            bucket = {"value": value, "types": {}, "sources": set(), "occurrences": [], "locs": set()}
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

    # A path that already appears with an HTTP method is not repeated as a method-less endpoin
    complete_paths = {item["value"].split(" ", 1)[-1] for item in out if item["category"] == "api_endpoints_complete"}
    out = [
        item for item in out
        if not (item["category"] in ("api_endpoints_partial", "paths_internal")
                and item["value"] in complete_paths)
    ]
    out.sort(key=lambda x: (order.get(x["category"], 999), x["type"], x["value"]))
    return out

def format_location(occ: dict[str, Any]) -> str:
    if occ["line"] > 0: return f"{occ['file']}:{occ['line']}:{occ['column']}"
    return f"{occ['file']} ({occ['source']})"

def ordered_categories(by_cat: dict[str, Any]) -> list[str]:
    known = [c for c in CATEGORY_ORDER if c in by_cat]
    return known + [c for c in by_cat if c not in CATEGORY_ORDER]

def render_text(report: ScanReport, verbose_level: int) -> str:
    aggregated = aggregate_findings(report.findings)
    lines: list[str] = []
    ap = lines.append

    total_matches = sum(len(item["occurrences"]) for item in aggregated)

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

    # Credentials combines usernames and password findings
    credentials = {"Usernames": [], "Passwords": [], }

    other_categories: dict[str, list[str]] = {}
    technologies: list[str] = []

    for item in aggregated:
        category = item["category"]
        value = item["value"]

        if category == "usernames":
            credentials["Usernames"].append(value)

        elif category == "credentials":
            credentials["Passwords"].append(value)

        elif category == "technology":
            # The engine reports "name version" already, so the value is shown as-is; only an unversio
            technologies.append(value)

        else:
            other_categories.setdefault(category, []).append(value)

    # Render credentials first
    if any(credentials.values()):
        ap("Credentials")

        for label in ("Usernames", "Passwords"):
            values = credentials[label]

            if not values: continue

            ap(f"  {label}:")

            for value in values: ap(f"    - {value}")

            ap("")

    # Render technologies in one section
    if technologies:
        ap("Technologies")

        for technology in sorted(set(technologies), key=str.lower): ap(f"  - {technology}")

        ap("")

    # Render all remaining categories
    for category in CATEGORY_ORDER:
        if category not in other_categories: continue

        values = other_categories[category]

        title = category.replace("_", " ").title()
        ap(title)

        for value in values: ap(f"  - {value}")

        ap("")

    if verbose_level >= 4 and report.errors:
        ap("Errors")
        for error in report.errors: ap(f"  - {error}")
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
                "occurrences": item["occurrences"],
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
    for item in aggregated: by_cat.setdefault(item["category"], []).append(item)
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
            out.append(f'<details class="cat" open><summary>{title}' f'<span class="count">{len(items)}</span></summary><table>')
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
    if fmt == "json": return render_json(report)
    if fmt == "html": return render_html(report)
    return render_text(report, verbose_level)

def resolve_format(args: Namespace) -> str:
    if args.format: return args.format
    if args.output:
        suffix = Path(args.output).suffix.lower()
        if suffix == ".json": return "json"
        if suffix in (".html", ".htm"): return "html"
    return "text"

# cli

def parse_args(argv: list[str]) -> Namespace:
    parser = ArgumentParser(
        prog="sensitive_scanner",
        description="Scan for sensitive data (default: *.js in the current directory only).",
        epilog=(
            "Exit codes: 0=success, 1=findings (with --fail-on-findings), "
            "2=error, 3=no files matched, 130=interrupted"
        ),
    )
    parser.add_argument("-p", "--path", default=None, help="File or directory to scan (default: current directory).")
    parser.add_argument("-r", "--recursive", action="store_true", help="Recurse into subdirectories.")
    parser.add_argument("-a", "--all", dest="scan_all", action="store_true", help="Scan all file types.")
    parser.add_argument("--ext", default=None,
                        help="Comma-separated extensions, e.g. js,ts,py,json.")
    parser.add_argument("--max-size", type=parse_size, default=DEFAULT_MAX_SIZE,
                        help=f"Max file size (default: {fmt_size(DEFAULT_MAX_SIZE)}).")
    parser.add_argument("--exclude", default=None, help="Comma-separated categories to exclude.")
    parser.add_argument("--exclude-pattern", default=None, help="Comma-separated regex patterns to exclude values.")
    parser.add_argument("--no-dedupe", action="store_false", dest="dedupe",
                        help="Scan files even if their content is identical to an earlier file.")
    parser.add_argument("--no-default-excludes", action="store_true",
                        help="Do not skip node_modules, .git, etc. when recursing.")
    parser.add_argument("--metadata-noise", action="store_true",
                        help="Also report low-value metadata keys such as "
                             "DateTime, Make, Model and Software.")
    parser.add_argument("-v", action="count", default=0, help="Increase verbosity (-v, -vv, -vvv, -vvvv).")
    parser.add_argument("--verbose", type=int, default=None, help="Verbosity level 0-4.")
    parser.add_argument("--output", default=None, help="Write report to file.")
    parser.add_argument("--format", choices=("text", "json", "html"), default=None,
                        help="Report format (default: inferred from --output extension, else text).")
    parser.add_argument("--fail-on-findings", action="store_true", help="Exit 1 if any findings (for CI).")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI colors.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {TOOL_VERSION}")

    args = parser.parse_args(argv)

    if args.verbose is not None:
        if not 0 <= args.verbose <= 4: parser.error("--verbose must be 0..4")
        args.verbosity = args.verbose
    else:
        args.verbosity = min(args.v, 4)
    return args

def check_optional_lib(kind: str) -> str | None:
    if kind == "pdf" and not _HAS_PYPDF:
        return ("pypdf is not installed; PDF text/metadata extraction disabled. " "Install with: pip install pypdf")
    if kind == "image" and not _HAS_PIL:
        return ("Pillow is not installed; image metadata extraction disabled. " "Install with: pip install pillow")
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
        if isinstance(exc.code, int): return exc.code
        return EXIT_SUCCESS if exc.code is None else EXIT_ERROR

    init_colors(args.no_color)
    verbose = args.verbosity
    out_format = resolve_format(args)
    # With json/html on stdout, live progress goes to stderr to keep stdout clean
    live = sys_stderr if (out_format != "text" and not args.output) else sys_stdout

    def say(message: str) -> None: print(message, file=live)

    base = Path(args.path).resolve() if args.path else Path(os_getcwd()).resolve()
    if not base.exists():
        print(Colors.red(f"Error: path does not exist: {base}"), file=sys_stderr)
        return EXIT_ERROR
    # Office packages are zip containers but they are handled by extract_office, so they must
    if (
        base.is_file()
        and base.suffix.lower() in ARCHIVE_EXTENSIONS
        and base.suffix.lower() not in OFFICE_EXTENSIONS
    ):
        print(Colors.red(f"Error: archive input is not supported: {base.name}"), file=sys_stderr)
        return EXIT_ERROR

    explicit_exts: tuple[str, ...] = tuple(
        "." + e.strip().lstrip(".").lower()
        for e in (args.ext or "").split(",") if e.strip()
    )
    scan_all = args.scan_all

    excluded_categories = frozenset(c.lower() for c in parse_comma_list(args.exclude))
    unknown = excluded_categories - ALL_CATEGORIES
    if unknown:
        print(Colors.yellow(f"Warning: unknown categories ignored: {', '.join(sorted(unknown))}"), file=sys_stderr)

    excluded_pattern_strs = parse_comma_list(args.exclude_pattern)
    compiled_excludes: list[re_Pattern[str]] = []
    for pat in excluded_pattern_strs:
        try:
            compiled_excludes.append(re_compile(pat))
        except Exception as exc:
            print(Colors.red(f"Error: invalid --exclude-pattern '{pat}': {exc}"), file=sys_stderr)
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
            "metadata_noise": args.metadata_noise,
            "use_default_excludes": not args.no_default_excludes,
            "verbosity": verbose,
            "format": out_format,
        },
    )

    start = time_perf_counter()
    exit_code = EXIT_SUCCESS
    tracker = DuplicateTracker(args.dedupe)
    warned: set[str] = set()
    # Live progress is only meaningful on a terminal; when the output stream is redirected or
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
            ext_desc = ", ".join(explicit_exts) if explicit_exts else ("all" if scan_all else ".js")
            print(Colors.yellow(
                f"No files matched (filter: {ext_desc}). "
                f"Use --ext or --all to include other file types."),
                file=sys_stderr)
            report.duration_sec = time_perf_counter() - start
            print(render_report(report, out_format, verbose))
            return EXIT_NO_FILES

        say(Colors.cyan(f"\n  SenseScan | Starting scan of {len(files)} files\n"))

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
                    say(Colors.yellow(f"  [skip] {file_path.name} ({fmt_size(size)}) > " f"--max-size {fmt_size(args.max_size)}"))
                continue

            original = tracker.check(file_path, size)
            if original is not None:
                report.duplicate_files.append((str(file_path), str(original)))
                report.skipped_files += 1
                if verbose >= 3: say(Colors.dim(f"  [dupe] {file_path.name} == {original}"))
                continue

            if verbose >= 1: say(Colors.blue(f"  Scanning: {file_path}"))

            try:
                result = scan_file(file_path, active, excluded_categories, exclude_patterns_tuple, metadata_noise=args.metadata_noise)
            except Exception as exc:
                report.errors.append(f"{file_path}: unhandled {exc}")
                if verbose >= 4: say(Colors.red(f"  error: {traceback_format_exc()}"))
                continue

            report.errors.extend(f"{file_path}: {err}" for err in result.errors)

            if result.skipped_reason:
                report.skipped_files += 1
                if verbose >= 3: say(Colors.dim(f"  [skip] {file_path.name} ({result.skipped_reason})"))
                continue

            if result.kind in ("pdf", "image") and result.kind not in warned:
                warned.add(result.kind)
                warn = check_optional_lib(result.kind)
                if warn: print(Colors.yellow(f"  warning: {warn}"), file=sys_stderr)

            report.scanned_files += 1
            report.file_results.append(result)
            report.findings.extend(result.findings)

            if verbose >= 1:
                say(f"      -> {len(result.findings)} finding(s)")
                for f in result.findings: say(f"         [{f.category}/{f.type}] {f.value}")

            if verbose >= 2:
                found_cats = {f.category for f in result.findings}
                searched_cats = {spec.category for spec in active}
                for cat in sorted(searched_cats - found_cats): say(Colors.dim(f"         (no findings in: {cat})"))

            if verbose >= 3:
                say(Colors.dim(
                    f"         time={result.duration_ms:.1f}ms "
                    f"size={fmt_size(result.size)} "
                    f"patterns={result.patterns_checked} kind={result.kind}"))

            if verbose >= 4:
                for err in result.errors: say(Colors.red(f"         ! {err}"))

    except KeyboardInterrupt:
        print(Colors.yellow("\nInterrupted by user."), file=sys_stderr)
        exit_code = EXIT_INTERRUPTED
    except Exception as exc:
        print(Colors.red(f"Fatal: {exc}"), file=sys_stderr)
        if verbose >= 4: print(traceback_format_exc(), file=sys_stderr)
        exit_code = EXIT_ERROR

    if show_progress:
        label = "Scan completed" if exit_code == EXIT_SUCCESS else "Scan stopped"
        line = (f"  {label} | Scanned: {report.scanned_files}" f" | Skipped: {report.skipped_files}")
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
        print(f"  Files scanned: {report.scanned_files} " f"(skipped {report.skipped_files})")
        print(f"  Unique findings: {len(aggregate_findings(report.findings))}")
    else:
        if verbose >= 1 and out_format == "text": print()
        print(rendered)

    if exit_code == EXIT_SUCCESS and args.fail_on_findings and report.findings: exit_code = EXIT_FINDINGS
    return exit_code

if __name__ == "__main__":
    if sys_version_info < (3, 12):
        print("Python 3.12 or newer is required.", file=sys_stderr)
        sys_exit(EXIT_ERROR)
    sys_exit(main())
