FROM node:20-alpine

WORKDIR /app

# Install dependencies
COPY package.json package-lock.json ./
RUN npm ci --only=production

# Copy application code
COPY server.js db.js supabase.js ./
COPY public public/
COPY certs certs/

# Create data directory for persistent storage
RUN mkdir -p /var/data

# Expose ports
EXPOSE 3000 3001 3443

# Start server
CMD ["npm", "start"]
