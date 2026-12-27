FROM nginx:alpine

# Copy NGINX configuration
COPY nginx.conf /etc/nginx/nginx.conf

# Create directory for test certificates
RUN mkdir -p /etc/nginx/test-certs

# Expose ports for E-Series (8443) and SolidFire (443)
EXPOSE 443 8443

# Health check
HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 \
    CMD wget --no-verbose --tries=1 --spider https://localhost:443/ || exit 1

CMD ["nginx", "-g", "daemon off;"]
