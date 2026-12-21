FROM mcr.microsoft.com/dotnet/sdk:8.0 AS build
WORKDIR /src
COPY ConsultaPlaca.Api/ConsultaPlaca.Api.csproj ConsultaPlaca.Api/
RUN dotnet restore ConsultaPlaca.Api/ConsultaPlaca.Api.csproj
COPY ConsultaPlaca.Api/ ConsultaPlaca.Api/
RUN dotnet publish ConsultaPlaca.Api/ConsultaPlaca.Api.csproj -c Release -o /app --no-restore

FROM mcr.microsoft.com/dotnet/aspnet:8.0
WORKDIR /app
COPY --from=build /app .
ENV ASPNETCORE_URLS=http://0.0.0.0:8080 DATA_FILE=/data/data.json
VOLUME ["/data"]
EXPOSE 8080
ENTRYPOINT ["dotnet", "ConsultaPlaca.Api.dll"]
