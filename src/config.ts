// src/config.ts

import fs from "fs";
import path from "path";
import dotenv from "dotenv";

/* ──────────────────────────────────────────────────────────────
   ENTORNO
────────────────────────────────────────────────────────────── */

const isProd = process.env.NODE_ENV === "production";

const envFile = isProd ? ".env.production" : ".env.development";

const envPath = path.resolve(process.cwd(), envFile);

/* ──────────────────────────────────────────────────────────────
   CARGA DE VARIABLES

   En Railway normalmente no existe un archivo .env.production.
   Las variables son inyectadas directamente en process.env.

   En desarrollo local sí podemos utilizar .env.development.
────────────────────────────────────────────────────────────── */

if (fs.existsSync(envPath)) {
  dotenv.config({
    path: envPath,
  });

  console.log(`🟢 Cargando variables desde ${envFile}`);
} else if (!isProd) {
  console.warn(`⚠️ No se encontró ${envFile}. Se utilizarán variables del entorno.`);
}

/* ──────────────────────────────────────────────────────────────
   HELPERS
────────────────────────────────────────────────────────────── */

const must = (key: string): string => {
  const raw = process.env[key];

  if (raw === undefined || String(raw).trim() === "") {
    throw new Error(`Falta variable de entorno: ${key}`);
  }

  return String(raw).trim();
};

const opt = (key: string, fallback: string): string => String(process.env[key] ?? fallback).trim();

const optBool01 = (key: string, fallback: "0" | "1" = "0"): "0" | "1" => {
  const value = opt(key, fallback);

  return value === "1" ? "1" : "0";
};

const optCsv = (key: string, fallback: string): string[] =>
  opt(key, fallback)
    .split(",")
    .map((value) => value.trim())
    .filter(Boolean);

/* ──────────────────────────────────────────────────────────────
   CONFIG GLOBAL WELI

   IMPORTANTE:
   Ningún secreto posee fallback hardcodeado.

   Esto aplica tanto para:
   - producción;
   - desarrollo.

   Los secretos deben provenir exclusivamente de variables
   de entorno.
────────────────────────────────────────────────────────────── */

export const CONFIG = {
  NODE_ENV: process.env.NODE_ENV ?? "development",

  PORT: Number.isFinite(Number(process.env.PORT)) ? Number(process.env.PORT) : 8000,

  /* -----------------------------------------------------------
     JWT

     SECRETO:
     siempre obligatorio.
  ----------------------------------------------------------- */

  JWT_SECRET: must("JWT_SECRET"),

  JWT_EXPIRES_IN: opt("JWT_EXPIRES_IN", "12h"),

  JWT_ISSUER: opt("JWT_ISSUER", "weli"),

  JWT_AUDIENCE: opt("JWT_AUDIENCE", "web"),

  /* -----------------------------------------------------------
     AUTH
  ----------------------------------------------------------- */

  AUTH_PERF_LOG: optBool01("AUTH_PERF_LOG", "0"),

  /* -----------------------------------------------------------
     CORS

     No constituye secreto.
  ----------------------------------------------------------- */

  CORS_ORIGIN: isProd ? must("CORS_ORIGIN") : opt("CORS_ORIGIN", "http://localhost:5173"),

  CORS_ORIGINS: isProd ? optCsv("CORS_ORIGIN", "") : optCsv("CORS_ORIGIN", "http://localhost:5173"),

  /* -----------------------------------------------------------
     DATABASE

     SECRETO:
     siempre obligatorio.

     No existe contraseña ni URL de fallback dentro del código.
  ----------------------------------------------------------- */

  DATABASE_URL: must("DATABASE_URL"),
} as const;
