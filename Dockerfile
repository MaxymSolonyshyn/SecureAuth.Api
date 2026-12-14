FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src

# Restore in its own layer so source edits don't re-download packages.
COPY src/SecureAuth.Api/SecureAuth.Api.csproj src/SecureAuth.Api/
RUN dotnet restore src/SecureAuth.Api/SecureAuth.Api.csproj

COPY src/ src/
RUN dotnet publish src/SecureAuth.Api/SecureAuth.Api.csproj -c Release -o /app --no-restore

FROM mcr.microsoft.com/dotnet/aspnet:10.0
WORKDIR /app
COPY --from=build /app .

ENV ASPNETCORE_HTTP_PORTS=8080
EXPOSE 8080
# Owned by the app user, so the volume mounted here is writable.
RUN mkdir /keys && chown $APP_UID /keys
USER $APP_UID
ENTRYPOINT ["dotnet", "SecureAuth.Api.dll"]
