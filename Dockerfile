FROM php:8.2-apache

# Install ClamAV and dependencies
RUN apt-get update && apt-get install -y \
    clamav \
    clamav-daemon \
    clamav-freshclam \
    libclamav-dev \
    && rm -rf /var/lib/apt/lists/*

# Stop freshclam service and update virus definitions
RUN freshclam || true

# Enable Apache mod_rewrite
RUN a2enmod rewrite headers

# Set working directory
WORKDIR /var/www/html

# Copy application files
COPY index.html /var/www/html/
COPY .htaccess /var/www/html/
COPY api/ /var/www/html/api/

# Create images directory with proper permissions
RUN mkdir -p /var/www/html/images && \
    chmod 777 /var/www/html/images

# Copy custom ClamAV signatures
COPY docker/clamav-signatures/webshell.ndb /var/lib/clamav/
COPY docker/clamav-signatures/webshell.yar /var/lib/clamav/

# Set proper permissions for ClamAV database files
RUN chown -R clamav:clamav /var/lib/clamav && \
    chmod 644 /var/lib/clamav/webshell.ndb /var/lib/clamav/webshell.yar

# Configure Apache to allow .htaccess
RUN sed -i '/<Directory \/var\/www\/>/,/<\/Directory>/ s/AllowOverride None/AllowOverride All/' /etc/apache2/apache2.conf

# Increase Apache header size limits for large file uploads and Burp Suite requests
RUN echo "LimitRequestFieldSize 262144" >> /etc/apache2/apache2.conf && \
    echo "LimitRequestLine 262144" >> /etc/apache2/apache2.conf && \
    echo "LimitRequestFields 200" >> /etc/apache2/apache2.conf

# Increase PHP upload limits
RUN echo "upload_max_filesize = 64M" > /usr/local/etc/php/conf.d/uploads.ini && \
    echo "post_max_size = 64M" >> /usr/local/etc/php/conf.d/uploads.ini

# VULNERABILITY: Enable PHP execution in images directory (makes uploaded PHP files executable)
RUN echo '<Directory /var/www/html/images>' >> /etc/apache2/apache2.conf && \
    echo '    Options +ExecCGI' >> /etc/apache2/apache2.conf && \
    echo '    AddHandler application/x-httpd-php .php' >> /etc/apache2/apache2.conf && \
    echo '    Require all granted' >> /etc/apache2/apache2.conf && \
    echo '</Directory>' >> /etc/apache2/apache2.conf

# Copy start script
COPY docker/start.sh /usr/local/bin/start.sh
RUN chmod +x /usr/local/bin/start.sh

CMD ["/usr/local/bin/start.sh"]

# Expose port 80
EXPOSE 80

# Start script to run freshclam and apache
COPY docker/start.sh /usr/local/bin/start.sh
RUN chmod +x /usr/local/bin/start.sh

CMD ["/usr/local/bin/start.sh"]
