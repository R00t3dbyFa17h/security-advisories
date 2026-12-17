#!/bin/sh
set -e
cd /app
sed -i 's/^APP_DEBUG=.*/APP_DEBUG=false/; s#^APP_URL=.*#APP_URL=http://127.0.0.1:8000#' .env
grep -q '^STATAMIC_PRO_ENABLED' .env && sed -i 's/^STATAMIC_PRO_ENABLED=.*/STATAMIC_PRO_ENABLED=true/' .env || echo 'STATAMIC_PRO_ENABLED=true' >> .env
mkdir -p content/assets resources/users users public/assets/docs
printf 'title: Assets\ndisk: assets\n' > content/assets/assets.yaml
cat > resources/users/roles.yaml <<'YAML'
uploader:
  title: Uploader
  permissions:
    - 'access cp'
    - 'view assets assets'
    - 'upload assets assets'
YAML
hash() { php -r 'echo password_hash($argv[1], PASSWORD_BCRYPT);' "$1"; }
printf 'name: Site Owner\nsuper: true\npassword_hash: %s\n' "$(hash 'lab-admin-pass')" > users/admin@lab.test.yaml
printf 'name: Uploader\nroles:\n  - uploader\npassword_hash: %s\n' "$(hash 'lab-uploader-pass')" > users/uploader@lab.test.yaml
printf 'console.log("original site.js published by the site owner");\n' > public/assets/site.js
printf '%%PDF-1.4\n%% original price list published by the site owner\n%%%%EOF\n' > public/assets/docs/pricelist.pdf
php please stache:refresh >/dev/null 2>&1 || true
php please --version
