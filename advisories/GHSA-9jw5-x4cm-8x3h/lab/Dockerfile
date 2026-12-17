# Statamic (Laravel) site with Pro features on, file-based users, one "uploader" role.
# Build twice to compare:  STATAMIC_VERSION=6.42.0 (vulnerable)  /  STATAMIC_VERSION=6.44.3 (fixed)
FROM composer:2 AS composer

FROM php:8.3-cli-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends git unzip libzip-dev libpng-dev libjpeg-dev libfreetype6-dev libicu-dev \
 && docker-php-ext-configure gd --with-jpeg --with-freetype \
 && docker-php-ext-install -j4 gd zip intl exif bcmath \
 && rm -rf /var/lib/apt/lists/*
COPY --from=composer /usr/bin/composer /usr/local/bin/composer
ENV COMPOSER_ALLOW_SUPERUSER=1 COMPOSER_NO_INTERACTION=1
WORKDIR /app
RUN composer create-project --no-scripts statamic/statamic . \
 && cp .env.example .env
ARG STATAMIC_VERSION=6.42.0
# This lab intentionally installs a version with a published advisory, so disable Composer's
# advisory block for the build. Do NOT do this in a real project.
RUN composer config --no-plugins --global policy.advisories.block false \
 && composer require --no-scripts --with-all-dependencies "statamic/cms:${STATAMIC_VERSION}" \
 && composer run-script post-autoload-dump \
 && php artisan key:generate --force
COPY seed.sh /seed.sh
RUN sh /seed.sh
EXPOSE 8000
CMD ["php", "artisan", "serve", "--host=0.0.0.0", "--port=8000"]
