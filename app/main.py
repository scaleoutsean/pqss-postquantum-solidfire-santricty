"""
FastAPI application for PQC Storage Security System.
"""

from fastapi import FastAPI, HTTPException, BackgroundTasks
from fastapi.responses import JSONResponse
from typing import Dict, List
import logging
import asyncio
from pathlib import Path
from contextlib import asynccontextmanager

from config import Settings, SystemConfig
from utils import get_vault_client, retrieve_secret_from_vault
from siem import SIEMLogger, log_proxy_started, log_certificate_expiring, log_certificate_expired
from cert_monitor import CertificateMonitor, InfluxDBReporter, PrometheusReporter

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

settings = Settings()

# Global instances
siem_logger = None
cert_monitor = None
influxdb_reporter = None
prometheus_reporter = None


@asynccontextmanager
async def lifespan(application: FastAPI):
    """Initialize services on startup."""
    global siem_logger, cert_monitor, influxdb_reporter, prometheus_reporter
    
    # Initialize SIEM if enabled
    if settings.siem_enabled and settings.siem_host:
        try:
            siem_logger = SIEMLogger(
                host=settings.siem_host,
                port=settings.siem_port,
                protocol=settings.siem_protocol,
                format_type=settings.siem_format
            )
            log_proxy_started(siem_logger)
            logger.info(f"SIEM logging enabled: {settings.siem_host}:{settings.siem_port} ({settings.siem_format})")
        except Exception as e:
            logger.error(f"Failed to initialize SIEM logger: {e}")
    
    # Initialize certificate monitoring if enabled
    if settings.cert_monitoring_enabled:
        try:
            # Get endpoints from Vault config
            vault_client = get_vault_client(settings.vault_addr, settings.vault_token)
            config = retrieve_secret_from_vault(vault_client, "pqss/config")
            
            if config and config.get("endpoints"):
                cert_monitor = CertificateMonitor(config["endpoints"])
                logger.info("Certificate monitoring initialized")
                
                # Initialize reporters based on TSDB type
                if settings.tsdb_type == "influxdb3":
                    if settings.influxdb_url and settings.influxdb_token:
                        influxdb_reporter = InfluxDBReporter(
                            url=settings.influxdb_url,
                            token=settings.influxdb_token,
                            bucket=settings.influxdb_bucket,
                            ca_cert=settings.influxdb_ca_cert,
                        )
                        logger.info(f"InfluxDB reporter enabled: {settings.influxdb_url}")
                        asyncio.create_task(certificate_check_loop())
                    else:
                        logger.warning("InfluxDB selected but URL/token not configured")
                        
                elif settings.tsdb_type == "prometheus":
                    prometheus_reporter = PrometheusReporter()
                    logger.info("Prometheus reporter enabled (metrics at /metrics)")
                    asyncio.create_task(certificate_check_loop())
                    
                else:
                    logger.warning(f"Unknown TSDB type: {settings.tsdb_type}")
            else:
                logger.warning("Certificate monitoring enabled but no endpoints found in config")
        except Exception as e:
            logger.error(f"Failed to initialize certificate monitoring: {e}")

    yield


# Initialize FastAPI app
app = FastAPI(
    title="PQSS - Post-Quantum SolidFire and SANtricity",
    description="API for managing PQC-enabled reverse proxy for SolidFire and SANtricity",
    version="0.2.0",
    lifespan=lifespan
)


async def certificate_check_loop():
    """Background task to periodically check certificates."""
    global cert_monitor, influxdb_reporter, prometheus_reporter, siem_logger
    
    logger.info(f"Starting certificate check loop (interval: {settings.check_interval}s)")
    
    while True:
        try:
            await asyncio.sleep(settings.check_interval)
            
            if cert_monitor:
                logger.info("Running certificate check...")
                cert_data = cert_monitor.check_all_endpoints()
                
                # Send to InfluxDB
                if influxdb_reporter and cert_data:
                    success = influxdb_reporter.send_metrics(cert_data)
                    if success:
                        logger.info(f"Sent {len(cert_data)} certificate metrics to InfluxDB")
                
                # Update Prometheus metrics
                if prometheus_reporter and cert_data:
                    success = prometheus_reporter.update_metrics(cert_data)
                    if success:
                        logger.info(f"Updated Prometheus metrics for {len(cert_data)} certificates")
                
                # Check for expiring/expired certificates and alert via SIEM
                if siem_logger:
                    for cert in cert_data:
                        if cert.get('check_success'):
                            days = cert.get('days_remaining', 0)
                            hostname = cert.get('hostname', 'unknown')
                            
                            if cert.get('is_expired'):
                                log_certificate_expired(siem_logger, hostname)
                            elif days < 30:
                                log_certificate_expiring(siem_logger, hostname, days)
                
        except Exception as e:
            logger.error(f"Error in certificate check loop: {e}")


@app.get("/")
async def root():
    """Root endpoint."""
    return {
        "name": "PQSS",
        "version": "0.2.0",
        "description": "Post-Quantum Storage Security System"
    }


@app.get("/health")
async def health_check():
    """Health check endpoint."""
    try:
        # Check Vault connectivity
        vault_client = get_vault_client(settings.vault_addr, settings.vault_token)
        vault_healthy = vault_client.is_authenticated()
        
        return {
            "status": "healthy" if vault_healthy else "degraded",
            "vault": "connected" if vault_healthy else "disconnected"
        }
    except Exception as e:
        logger.error(f"Health check failed: {e}")
        return JSONResponse(
            status_code=503,
            content={"status": "unhealthy", "error": str(e)}
        )


@app.get("/config")
async def get_config():
    """Get current system configuration."""
    try:
        vault_client = get_vault_client(settings.vault_addr, settings.vault_token)
        config = retrieve_secret_from_vault(vault_client, "pqss/config")
        
        if not config:
            raise HTTPException(status_code=404, detail="Configuration not found")
            
        return config
    except Exception as e:
        logger.error(f"Failed to retrieve config: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/endpoints")
async def list_endpoints():
    """List all configured proxy endpoints."""
    try:
        vault_client = get_vault_client(settings.vault_addr, settings.vault_token)
        config = retrieve_secret_from_vault(vault_client, "pqss/config")
        
        if not config:
            return {"endpoints": []}
            
        return {"endpoints": config.get("endpoints", [])}
    except Exception as e:
        logger.error(f"Failed to list endpoints: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/status/nginx")
async def nginx_status():
    """Get NGINX status."""
    # This would check if NGINX is running and healthy
    # For now, return placeholder
    return {
        "status": "running",
        "config": "/generated/nginx.conf",
        "endpoints": "configured"
    }


@app.post("/reload")
async def reload_nginx():
    """Reload NGINX configuration."""
    # This would trigger an NGINX reload
    # Implementation depends on how we communicate with NGINX container
    return {
        "status": "success",
        "message": "NGINX configuration reloaded"
    }


@app.get("/certificates/check")
async def check_certificates_now():
    """Manually trigger certificate check."""
    global cert_monitor, influxdb_reporter
    
    if not cert_monitor:
        raise HTTPException(
            status_code=503,
            detail="Certificate monitoring not enabled or not initialized"
        )
    
    try:
        logger.info("Manual certificate check requested")
        cert_data = cert_monitor.check_all_endpoints()
        
        # Send to InfluxDB if configured
        if influxdb_reporter and cert_data:
            influxdb_reporter.send_metrics(cert_data)
        
        return {
            "status": "success",
            "certificates_checked": len(cert_data),
            "results": cert_data
        }
    except Exception as e:
        logger.error(f"Failed to check certificates: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/certificates/status")
async def get_certificates_status():
    """Get current certificate status summary."""
    global cert_monitor, prometheus_reporter
    
    if not cert_monitor:
        raise HTTPException(
            status_code=503,
            detail="Certificate monitoring not enabled"
        )
    
    try:
        cert_data = cert_monitor.check_all_endpoints()
        
        # Calculate summary statistics
        total = len(cert_data)
        expired = sum(1 for c in cert_data if c.get('is_expired', False))
        expiring_soon = sum(1 for c in cert_data if c.get('expires_soon', False) and not c.get('is_expired'))
        healthy = total - expired - expiring_soon
        pqc_enabled = sum(1 for c in cert_data if c.get('is_pqc', False))
        
        return {
            "summary": {
                "total_certificates": total,
                "healthy": healthy,
                "expiring_soon": expiring_soon,
                "expired": expired,
                "pqc_enabled": pqc_enabled
            },
            "monitoring": {
                "enabled": settings.cert_monitoring_enabled,
                "check_interval": settings.check_interval,
                "tsdb_type": settings.tsdb_type,
                "influxdb_configured": influxdb_reporter is not None,
                "prometheus_configured": prometheus_reporter is not None
            },
            "certificates": cert_data
        }
    except Exception as e:
        logger.error(f"Failed to get certificate status: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/metrics")
async def prometheus_metrics():
    """
    Prometheus metrics endpoint.
    
    Returns certificate metrics in Prometheus text format.
    Only available when TSDB_TYPE=prometheus.
    """
    global prometheus_reporter
    
    if not prometheus_reporter:
        raise HTTPException(
            status_code=503,
            detail="Prometheus metrics not enabled. Set TSDB_TYPE=prometheus in configuration."
        )
    
    try:
        from prometheus_client import generate_latest, CONTENT_TYPE_LATEST
        from fastapi.responses import Response
        
        metrics = generate_latest(prometheus_reporter.get_registry())
        
        return Response(
            content=metrics,
            media_type=CONTENT_TYPE_LATEST
        )
    except Exception as e:
        logger.error(f"Failed to generate Prometheus metrics: {e}")
        raise HTTPException(status_code=500, detail=str(e))


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
