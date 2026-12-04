# PowerShell module image (maintenance only). Base pinned by digest (resolved 2026-12-04).
FROM mcr.microsoft.com/powershell:lts@sha256:43523d249630f65fdd8b56d1ef79ad968481dd195a4fa68a13a9b5e81d9506ce

LABEL maintainer="TechnologyAnimal" \
      description="Test-TlsProtocols - Audit SSL/TLS protocols and cipher suites" \
      version="2.1.0"

# Copy module into the PowerShell modules path
COPY Test-TlsProtocols/ /usr/local/share/powershell/Modules/Test-TlsProtocols/

ENTRYPOINT ["pwsh", "-Command"]
# No default scan target: the image never contacts a host unless told to.
CMD ["Import-Module Test-TlsProtocols; Get-Help Test-TlsProtocols"]
