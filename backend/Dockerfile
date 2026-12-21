FROM mcr.microsoft.com/dotnet/sdk:8.0 AS build
WORKDIR /src
COPY ConsultaPlaca.Api/ConsultaPlaca.Api.csproj ConsultaPlaca.Api/
RUN dotnet restore ConsultaPlaca.Api/ConsultaPlaca.Api.csproj
COPY ConsultaPlaca.Api/ ConsultaPlaca.Api/
RUN dotnet publish ConsultaPlaca.Api/ConsultaPlaca.Api.csproj -c Release -o /app --no-restore

FROM mcr.microsoft.com/dotnet/aspnet:8.0
WORKDIR /app
COPY --from=build /app .
ENV DATA_FILE=/data/data.json
VOLUME ["/data"]
EXPOSE 8080
# Render injeta PORT; localmente usa 8080.
ENTRYPOINT ["sh", "-c", "ASPNETCORE_URLS=http://0.0.0.0:${PORT:-8080} exec dotnet ConsultaPlaca.Api.dll"]
