FROM mcr.microsoft.com/dotnet/aspnet:10.0 AS base
WORKDIR /app
EXPOSE 80
# curl is used by the container health check
RUN apt-get update && apt-get install -y --no-install-recommends curl && rm -rf /var/lib/apt/lists/*

FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src
# Restore in its own layer so it is cached until the packages change
COPY Authly/Authly.csproj Authly/
RUN dotnet restore Authly/Authly.csproj
COPY Authly/ Authly/
RUN dotnet publish Authly/Authly.csproj -c Release -o /app/publish --no-restore /p:UseAppHost=false
# Without this script no page is rendered, not even the sign-in
RUN ls /app/publish/wwwroot/_framework/blazor.web*.js

FROM base AS final
WORKDIR /app
COPY --from=build /app/publish .

LABEL org.opencontainers.image.title="Authly"
LABEL org.opencontainers.image.description="Modern Authentication Server"
LABEL org.opencontainers.image.source="https://git.mjhome.cz/mklouda/authly"
LABEL org.opencontainers.image.url="https://git.mjhome.cz/mklouda/authly"
LABEL org.opencontainers.image.documentation="https://git.mjhome.cz/mklouda/authly/src/branch/master/README.md"
LABEL org.opencontainers.image.vendor="mklouda"
LABEL org.opencontainers.image.licenses="MIT"

# Empty mount points: a new volume must not start with the development accounts
RUN mkdir -p /app/wwwroot/data /app/wwwroot/keys

ENTRYPOINT ["dotnet", "Authly.dll"]
