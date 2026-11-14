FROM mcr.microsoft.com/dotnet/sdk:11.0.100-resolute@sha256:65f3c7c6a25a239ab3e6719f2896147e7b68242ff2d8818dd70498bde6ef8bea AS build

WORKDIR /source
COPY Directory.Build.props global.json ./
COPY src/UnifiMcp/UnifiMcp.csproj src/UnifiMcp/packages.lock.json src/UnifiMcp/
RUN dotnet restore src/UnifiMcp/UnifiMcp.csproj --locked-mode

COPY contracts/ contracts/
COPY src/UnifiMcp/ src/UnifiMcp/
RUN dotnet publish src/UnifiMcp/UnifiMcp.csproj \
    --configuration Release \
    --no-restore \
    --output /app \
    /p:UseAppHost=false

FROM mcr.microsoft.com/dotnet/aspnet:11.0.0-resolute-chiseled-extra@sha256:cea9d5494f358fe43082300c24d1cd9f651066b6b7de1e5735bca8d3ade68649

LABEL org.opencontainers.image.source="https://github.com/clintbnyc/NOCSmith"
LABEL org.opencontainers.image.title="NOCsmith by Clint"
LABEL org.opencontainers.image.description="Network intelligence, forged safely."

WORKDIR /app
COPY --from=build --chown=$APP_UID:$APP_UID /app/ ./

USER $APP_UID
ENTRYPOINT ["dotnet", "/app/unifi-mcp.dll"]
CMD ["serve-http"]
