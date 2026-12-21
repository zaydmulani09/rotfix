import subprocess
import sys
import tempfile

from PIL import Image, ImageFile

ImageFile.LOAD_TRUNCATED_IMAGES = True
im = Image.open(sys.argv[1])
im.load()
with tempfile.NamedTemporaryFile(suffix='.png') as t:
    im.convert('RGB').save(t.name)
    subprocess.run(['chafa', '--size', sys.argv[2] if len(sys.argv) > 2 else '60x16', t.name])
