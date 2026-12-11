// src/routers/academias.ts

import type { FastifyInstance, FastifyRequest } from "fastify";

import { z } from "zod";

import { db } from "../db";

import {
  blindIndex,
  decryptNullable,
  decryptRut,
  encryptNullable,
  encryptRut,
  rutBlindIndex,
  validateCryptoConfiguration,
} from "../services/crypto";

import { requireAuth, requireRoles, getEffectiveAcademiaId } from "../middlewares/authz";

/**

 * =========================================================

 * WELI - ACADEMIAS

 * =========================================================

 *

 * Onboarding administrado por Superadmin:

 *

 * 1. Datos principales de academia.

 * 2. Sucursales.

 * 3. Categorías.

 * 4. Tipos de pago habilitados.

 * 5. Tarifas base.

 * 6. SIN BENEFICIO automático.

 *

 * El objetivo es entregar cada nueva academia

 * con su configuración operacional inicial

 * prácticamente terminada.

 *

 * Después del onboarding:

 *

 * - Admin puede administrar categorías.

 * - Admin puede administrar tipos de pago.

 * - Admin puede modificar tarifas.

 * - Admin puede configurar beneficios.

 *

 * Los beneficios opcionales NO se administran

 * desde este router.

 *

 * Seguridad:

 *

 * Superadmin:

 * - crea

 * - lista

 * - actualiza

 * - elimina academias

 *

 * Admin / Staff:

 * - solamente pueden consultar su academia efectiva.

 *

 * Scope:

 *

 * Admin / Staff:

 * - academia desde JWT firmado.

 *

 * Superadmin:

 * - consulta global o academia seleccionada.

 * =========================================================

 */

/* =========================================================

   CONSTANTES

========================================================= */

const MAX_SUCURSALES = 50;

const MAX_CATEGORIAS = 50;

const MAX_TIPOS_PAGO = 50;

const MAX_NOMBRE_SUCURSAL = 100;

const MAX_NOMBRE_CATEGORIA = 50;

const MAX_LOGO_BASE64_CHARS = 2_800_000;
const LOGO_BODY_LIMIT = 4 * 1024 * 1024;

const ESTADO_ACTIVO = 1;

const ESTADO_INACTIVO_CONFIG = 0;

/* =========================================================

   SCHEMAS BASE

========================================================= */

const IdParam = z.object({
  id: z.coerce.number().int().positive(),
});

const EstadoSchema = z.coerce.number().int().positive().max(255);

const EstadoConfigSchema = z.coerce.number().int().min(0).max(1);

const TipoPagoConfigSchema = z

  .object({
    tipo_pago_id: z.coerce.number().int().positive(),

    monto: z.coerce.number().finite().nonnegative().max(999999999.99),

    estado_id: EstadoConfigSchema.optional().default(ESTADO_ACTIVO),
  })

  .strict();

const LogoMimeSchema = z.enum(["image/png", "image/jpeg", "image/webp"]);

const LogoWriteSchema = z
  .object({
    logo_base64: z.string().trim().min(1).max(MAX_LOGO_BASE64_CHARS).nullable(),
    logo_mime: LogoMimeSchema.nullable(),
  })
  .strict()
  .superRefine((value, ctx) => {
    const hasBase64 = value.logo_base64 !== null;
    const hasMime = value.logo_mime !== null;

    if (hasBase64 !== hasMime) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: "logo_base64 y logo_mime deben enviarse juntos o ambos en null",
      });
    }
  });

const validateOptionalLogoPair = (
  value: { logo_base64?: string | null; logo_mime?: "image/png" | "image/jpeg" | "image/webp" | null },
  ctx: z.RefinementCtx
) => {
  const base64Provided = value.logo_base64 !== undefined;
  const mimeProvided = value.logo_mime !== undefined;

  if (base64Provided !== mimeProvided) {
    ctx.addIssue({
      code: z.ZodIssueCode.custom,
      message: "logo_base64 y logo_mime deben enviarse juntos",
    });
    return;
  }

  if (!base64Provided) return;

  const hasBase64 = value.logo_base64 !== null;
  const hasMime = value.logo_mime !== null;

  if (hasBase64 !== hasMime) {
    ctx.addIssue({
      code: z.ZodIssueCode.custom,
      message: "logo_base64 y logo_mime deben contener valor o ser ambos null",
    });
  }
};

/* =========================================================

   CREATE

========================================================= */

const CreateSchema = z

  .object({
    nombre: z.string().trim().min(2).max(120),

    rut_academia: z.coerce.number().int().min(1_000_000).max(99_999_999),

    deporte_id: z.coerce.number().int().positive(),

    direccion: z.string().trim().min(3).max(180),

    ciudad_comuna_id: z.coerce.number().int().positive(),

    email: z.string().trim().email("Correo inválido").max(160),

    logo_base64: z.string().trim().min(1).max(MAX_LOGO_BASE64_CHARS).nullable().optional(),
    logo_mime: LogoMimeSchema.nullable().optional(),

    estado_id: EstadoSchema.optional().default(ESTADO_ACTIVO),

    sucursales: z

      .array(z.string().trim().min(2).max(MAX_NOMBRE_SUCURSAL))

      .min(1, "Debe registrar al menos una sucursal")

      .max(MAX_SUCURSALES, `No se pueden registrar más de ${MAX_SUCURSALES} sucursales`),

    /*

     * Las categorías pertenecen

     * directamente a la academia.

     *

     * No existe catálogo global.

     */

    categorias: z

      .array(z.string().trim().min(1).max(MAX_NOMBRE_CATEGORIA))

      .min(1, "Debe registrar al menos una categoría")

      .max(MAX_CATEGORIAS, `No se pueden registrar más de ${MAX_CATEGORIAS} categorías`),

    /*

     * Cada concepto proviene del catálogo

     * global tipo_pago.

     *

     * El monto pertenece exclusivamente

     * a la academia.

     */

    tipos_pago: z

      .array(TipoPagoConfigSchema)

      .min(1, "Debe configurar al menos un tipo de pago")

      .max(MAX_TIPOS_PAGO, `No se pueden configurar más de ${MAX_TIPOS_PAGO} tipos de pago`),
  })

  .strict()
  .superRefine(validateOptionalLogoPair);

/* =========================================================

   UPDATE

========================================================= */

const UpdateSucursalSchema = z

  .object({
    id: z.coerce.number().int().positive().optional(),

    nombre: z.string().trim().min(2).max(MAX_NOMBRE_SUCURSAL),
  })

  .strict();

const UpdateCategoriaSchema = z

  .object({
    id: z.coerce.number().int().positive().optional(),

    nombre: z.string().trim().min(1).max(MAX_NOMBRE_CATEGORIA),
  })

  .strict();

const UpdateSchema = z

  .object({
    nombre: z.string().trim().min(2).max(120).optional(),

    rut_academia: z.coerce.number().int().min(1_000_000).max(99_999_999).optional(),

    deporte_id: z.coerce.number().int().positive().optional(),

    direccion: z.string().trim().min(3).max(180).optional(),

    ciudad_comuna_id: z.coerce.number().int().positive().optional(),

    email: z.string().trim().email("Correo inválido").max(160).optional(),

    logo_base64: z.string().trim().min(1).max(MAX_LOGO_BASE64_CHARS).nullable().optional(),
    logo_mime: LogoMimeSchema.nullable().optional(),

    estado_id: EstadoSchema.optional(),

    sucursales: z.array(UpdateSucursalSchema).min(1).max(MAX_SUCURSALES).optional(),

    categorias: z.array(UpdateCategoriaSchema).min(1).max(MAX_CATEGORIAS).optional(),

    tipos_pago: z.array(TipoPagoConfigSchema).min(1).max(MAX_TIPOS_PAGO).optional(),
  })

  .strict()
  .superRefine(validateOptionalLogoPair);

/* =========================================================

   LIST

========================================================= */

const ListQuery = z.object({
  limit: z.coerce.number().int().positive().max(500).default(100),

  offset: z.coerce.number().int().nonnegative().default(0),

  q: z.string().trim().min(1).optional(),

  estado_id: z.coerce.number().int().positive().optional(),

  deporte_id: z.coerce.number().int().positive().optional(),
});

/* =========================================================

   HELPERS GENERALES

========================================================= */

function normalizeName(value: string): string {
  return String(value ?? "")
    .trim()

    .replace(/\s+/g, " ");
}

function comparableName(value: string): string {
  return normalizeName(value).toLocaleLowerCase("es");
}

function badRequest(message: string): never {
  const error: any = new Error(message);

  error.statusCode = 400;

  throw error;
}

function conflict(message: string): never {
  const error: any = new Error(message);

  error.statusCode = 409;

  throw error;
}

function extractRole(req: any): number {
  const raw = req?.user?.rol_id ?? req?.user?.role_id ?? req?.user?.role ?? req?.user?.rol ?? req?.rol_id ?? 0;

  const role = Number(raw);

  return Number.isInteger(role) ? role : 0;
}

function resolveAcademiaId(req: FastifyRequest): number {
  const academiaId = Number(getEffectiveAcademiaId(req));

  if (!Number.isInteger(academiaId) || academiaId <= 0) {
    const error: any = new Error("Academia efectiva inválida");

    error.statusCode = 403;

    throw error;
  }

  return academiaId;
}

function normalizeEmail(value: string): string {
  return String(value ?? "")
    .trim()

    .toLocaleLowerCase("es");
}

/**
 * Representación canónica utilizada exclusivamente para nombre_idx.
 * Debe coincidir con la utilizada durante la migración inicial.
 */
function normalizeAcademiaNameForIndex(value: string): string {
  return normalizeName(value).toLowerCase();
}

/**
 * Convierte una fila de academias a su contrato público.
 *
 * Durante la fase transitoria:
 * - prioriza las columnas cifradas;
 * - mantiene fallback legacy por compatibilidad;
 * - nunca expone ciphertext ni blind indexes.
 */
type AcademiaLegacyColumns = {
  nombre: boolean;
  rut_academia: boolean;
  direccion: boolean;
  email: boolean;
};

let academiaLegacyColumnsCache: AcademiaLegacyColumns | null = null;

async function getAcademiaLegacyColumns(): Promise<AcademiaLegacyColumns> {
  if (academiaLegacyColumnsCache) {
    return academiaLegacyColumnsCache;
  }

  const [rows]: any = await db.query(
    `
      SELECT COLUMN_NAME
      FROM INFORMATION_SCHEMA.COLUMNS
      WHERE TABLE_SCHEMA = DATABASE()
        AND TABLE_NAME = 'academias'
        AND COLUMN_NAME IN ('nombre', 'rut_academia', 'direccion', 'email')
    `
  );

  const names = new Set<string>(
    (Array.isArray(rows) ? rows : []).map((row: any) => String(row.COLUMN_NAME ?? row.column_name ?? ""))
  );

  academiaLegacyColumnsCache = {
    nombre: names.has("nombre"),
    rut_academia: names.has("rut_academia"),
    direccion: names.has("direccion"),
    email: names.has("email"),
  };

  return academiaLegacyColumnsCache;
}

function legacyAcademiaSelect(columns: AcademiaLegacyColumns): string {
  return [
    columns.nombre ? "a.nombre AS legacy_nombre" : "NULL AS legacy_nombre",
    columns.rut_academia ? "a.rut_academia AS legacy_rut_academia" : "NULL AS legacy_rut_academia",
    columns.direccion ? "a.direccion AS legacy_direccion" : "NULL AS legacy_direccion",
    columns.email ? "a.email AS legacy_email" : "NULL AS legacy_email",
  ].join(",\n              ");
}

function safeDecryptNullable(encrypted: unknown, fallback: unknown): string | null {
  if (encrypted === null || encrypted === undefined || String(encrypted).trim() === "") {
    return fallback === null || fallback === undefined ? null : String(fallback);
  }

  try {
    return decryptNullable(String(encrypted)) ?? (fallback == null ? null : String(fallback));
  } catch {
    return fallback === null || fallback === undefined ? null : String(fallback);
  }
}

function safeDecryptRut(encrypted: unknown, fallback: unknown): number | null {
  if (encrypted === null || encrypted === undefined || String(encrypted).trim() === "") {
    const fallbackNumber = Number(fallback);
    return Number.isFinite(fallbackNumber) && fallbackNumber > 0 ? fallbackNumber : null;
  }

  try {
    const rut = decryptRut(String(encrypted));
    const value = Number(rut);

    return Number.isFinite(value) && value > 0
      ? value
      : Number.isFinite(Number(fallback)) && Number(fallback) > 0
        ? Number(fallback)
        : null;
  } catch {
    const fallbackNumber = Number(fallback);
    return Number.isFinite(fallbackNumber) && fallbackNumber > 0 ? fallbackNumber : null;
  }
}

/**
 * Convierte una fila de academias a su contrato público.
 *
 * Compatibilidad de recuperación:
 * - intenta descifrar primero;
 * - si el ciphertext histórico ya no puede descifrarse,
 *   utiliza la columna legacy solamente si todavía existe;
 * - nunca expone ciphertext ni blind indexes.
 */
function normalizeAcademiaOut(row: any) {
  if (!row) return null;

  const out: Record<string, any> = { ...row };

  out.nombre = safeDecryptNullable(row.nombre_enc, row.legacy_nombre);
  out.rut_academia = safeDecryptRut(row.rut_academia_enc, row.legacy_rut_academia);
  out.direccion = safeDecryptNullable(row.direccion_enc, row.legacy_direccion);
  out.email = safeDecryptNullable(row.email_enc, row.legacy_email);

  delete out.nombre_enc;
  delete out.nombre_idx;
  delete out.rut_academia_enc;
  delete out.rut_academia_idx;
  delete out.direccion_enc;
  delete out.email_enc;

  delete out.legacy_nombre;
  delete out.legacy_rut_academia;
  delete out.legacy_direccion;
  delete out.legacy_email;

  return out;
}

async function validateCiudadComuna(conn: any, ciudadComunaId: number): Promise<void> {
  const [rows]: any = await conn.query(
    `

      SELECT

        cc.id,

        cc.estado_id,

        c.id AS ciudad_id,

        c.region_id AS ciudad_region_id,

        c.estado_id AS ciudad_estado_id,

        co.id AS comuna_id,

        co.region_id AS comuna_region_id

      FROM ciudad_comuna cc

      INNER JOIN ciudades c

        ON c.id = cc.ciudad_id

      INNER JOIN comunas co

        ON co.id = cc.comuna_id

      WHERE cc.id = ?

      LIMIT 1

    `,

    [ciudadComunaId]
  );

  if (!rows?.length) {
    badRequest("La relación ciudad/comuna seleccionada no existe");
  }

  const row = rows[0];

  if (Number(row.estado_id) !== ESTADO_ACTIVO) {
    badRequest("La relación ciudad/comuna seleccionada está inactiva");
  }

  if (Number(row.ciudad_estado_id) !== ESTADO_ACTIVO) {
    badRequest("La ciudad seleccionada está inactiva");
  }

  if (Number(row.ciudad_region_id) !== Number(row.comuna_region_id)) {
    badRequest("La ciudad y la comuna seleccionadas no pertenecen a la misma región");
  }
}

/* =========================================================

   ERRORES

========================================================= */

function mysqlError(error: any): {
  status: number;

  message: string;
} {
  if (error instanceof z.ZodError) {
    const first = error.issues?.[0];

    return {
      status: 400,

      message: first?.message ?? "Datos inválidos",
    };
  }

  if (error?.code === "ER_DUP_ENTRY") {
    return {
      status: 409,

      message: "Ya existe un registro con los mismos datos",
    };
  }

  if (error?.code === "ER_NO_REFERENCED_ROW_2") {
    return {
      status: 400,

      message: "Uno de los datos relacionados no existe o no es válido",
    };
  }

  if (error?.code === "ER_ROW_IS_REFERENCED_2" || String(error?.code ?? "").includes("ER_ROW_IS_REFERENCED")) {
    return {
      status: 409,

      message: "El registro posee información relacionada y no puede eliminarse",
    };
  }

  const status = Number(error?.statusCode ?? 400);

  return {
    status: Number.isInteger(status) && status >= 400 && status <= 599 ? status : 400,

    message: error?.message ?? "BAD_REQUEST",
  };
}

/* =========================================================

   VALIDACIONES DE DUPLICADOS

========================================================= */

function assertUniqueNames(values: string[], label: string): void {
  const normalized = values.map(comparableName);

  if (new Set(normalized).size !== normalized.length) {
    badRequest(`No se pueden registrar ${label} duplicados`);
  }
}

function assertUniquePositiveIds(values: number[], label: string): void {
  const ids = values.map(Number);

  if (ids.some((id) => !Number.isInteger(id) || id <= 0)) {
    badRequest(`Hay ${label} inválidos`);
  }

  if (new Set(ids).size !== ids.length) {
    badRequest(`No se pueden registrar ${label} duplicados`);
  }
}

function assertUniqueTiposPago(
  items: Array<{
    tipo_pago_id: number;
  }>
): void {
  assertUniquePositiveIds(
    items.map((item) => Number(item.tipo_pago_id)),

    "tipos de pago"
  );
}

/* =========================================================

   CATÁLOGO TIPO_PAGO

========================================================= */

async function validateTiposPagoCatalogo(conn: any, ids: number[]): Promise<void> {
  const uniqueIds = [...new Set(ids.map(Number))];

  if (!uniqueIds.length) {
    return;
  }

  const placeholders = uniqueIds.map(() => "?").join(", ");

  const [rows]: any = await conn.query(
    `

        SELECT

          id

        FROM tipo_pago

        WHERE id IN (

          ${placeholders}

        )

          AND estado_id = ?

      `,

    [...uniqueIds, ESTADO_ACTIVO]
  );

  const validIds = new Set<number>((rows ?? []).map((row: any) => Number(row.id)));

  for (const id of uniqueIds) {
    if (!validIds.has(id)) {
      badRequest(`El tipo de pago ${id} no existe o no está activo en el catálogo global`);
    }
  }
}

/* =========================================================

   SIN BENEFICIO

========================================================= */

async function getSinBeneficioPlanId(conn: any): Promise<number> {
  const [rows]: any = await conn.query(
    `

        SELECT

          id

        FROM planes_catalogo

        WHERE UPPER(

                TRIM(nombre)

              ) =

              'SIN BENEFICIO'

          AND estado_id = ?

        LIMIT 1

      `,

    [ESTADO_ACTIVO]
  );

  const id = Number(rows?.[0]?.id);

  if (!Number.isInteger(id) || id <= 0) {
    throw new Error('El catálogo global no contiene un beneficio activo "SIN BENEFICIO"');
  }

  return id;
}

/* =========================================================

   UPSERT TIPO DE PAGO

========================================================= */

async function upsertTipoPagoAcademia(
  conn: any,

  academiaId: number,

  tipoPagoId: number,

  estadoId: number
): Promise<void> {
  await conn.query(
    `

      INSERT INTO academia_tipo_pago (

        academia_id,

        tipo_pago_id,

        estado_id

      )

      VALUES (?, ?, ?)

      ON DUPLICATE KEY UPDATE

        estado_id =

          VALUES(estado_id)

    `,

    [academiaId, tipoPagoId, estadoId]
  );
}

/* =========================================================

   TARIFA VERSIONADA

========================================================= */

async function syncTarifaAcademiaVersionada(
  conn: any,

  academiaId: number,

  tipoPagoId: number,

  monto: number,

  estadoId: number
): Promise<void> {
  const [rows]: any = await conn.query(
    `

      SELECT

        id,

        monto,

        estado_id,

        es_vigente

      FROM tarifas_academia

      WHERE academia_id = ?

        AND tipo_pago_id = ?

        AND es_vigente = 1

      LIMIT 1

      FOR UPDATE

    `,

    [academiaId, tipoPagoId]
  );

  const current = rows?.[0] ?? null;

  if (Number(estadoId) !== ESTADO_ACTIVO) {
    if (current) {
      await conn.query(
        `

          UPDATE tarifas_academia

          SET

            estado_id = ?,

            es_vigente = NULL,

            vigencia_hasta = COALESCE(vigencia_hasta, NOW())

          WHERE id = ?

            AND academia_id = ?

            AND es_vigente = 1

        `,

        [ESTADO_INACTIVO_CONFIG, current.id, academiaId]
      );
    }

    return;
  }

  if (!current) {
    await conn.query(
      `

        INSERT INTO tarifas_academia (

          academia_id,

          tipo_pago_id,

          monto,

          vigencia_desde,

          vigencia_hasta,

          es_vigente,

          estado_id

        )

        VALUES (?, ?, ?, NOW(), NULL, 1, ?)

      `,

      [academiaId, tipoPagoId, monto, ESTADO_ACTIVO]
    );

    return;
  }

  if (Number(current.monto) === Number(monto)) {
    if (Number(current.estado_id) !== ESTADO_ACTIVO) {
      await conn.query(
        `

          UPDATE tarifas_academia

          SET

            estado_id = ?

          WHERE id = ?

            AND academia_id = ?

        `,

        [ESTADO_ACTIVO, current.id, academiaId]
      );
    }

    return;
  }

  await conn.query(
    `

      UPDATE tarifas_academia

      SET

        estado_id = ?,

        es_vigente = NULL,

        vigencia_hasta = NOW()

      WHERE id = ?

        AND academia_id = ?

        AND es_vigente = 1

    `,

    [ESTADO_INACTIVO_CONFIG, current.id, academiaId]
  );

  await conn.query(
    `

      INSERT INTO tarifas_academia (

        academia_id,

        tipo_pago_id,

        monto,

        vigencia_desde,

        vigencia_hasta,

        es_vigente,

        estado_id

      )

      VALUES (?, ?, ?, NOW(), NULL, 1, ?)

    `,

    [academiaId, tipoPagoId, monto, ESTADO_ACTIVO]
  );
}

async function deactivateOmittedTiposPago(conn: any, academiaId: number, desiredTipoPagoIds: number[]): Promise<void> {
  const [rows]: any = await conn.query(
    `

      SELECT

        tipo_pago_id

      FROM academia_tipo_pago

      WHERE academia_id = ?

        AND estado_id = ?

    `,

    [academiaId, ESTADO_ACTIVO]
  );

  const desired = new Set(desiredTipoPagoIds.map(Number));

  for (const row of rows ?? []) {
    const tipoPagoId = Number(row.tipo_pago_id);

    if (desired.has(tipoPagoId)) {
      continue;
    }

    await conn.query(
      `

        UPDATE academia_tipo_pago

        SET

          estado_id = ?

        WHERE academia_id = ?

          AND tipo_pago_id = ?

      `,

      [ESTADO_INACTIVO_CONFIG, academiaId, tipoPagoId]
    );

    await syncTarifaAcademiaVersionada(conn, academiaId, tipoPagoId, 0, ESTADO_INACTIVO_CONFIG);
  }
}

/* =========================================================

   GARANTIZAR SIN BENEFICIO

========================================================= */

async function ensureSinBeneficio(conn: any, academiaId: number): Promise<number> {
  const planId = await getSinBeneficioPlanId(conn);

  await conn.query(
    `

      INSERT INTO academia_plan (

        academia_id,

        plan_id,

        aplica_todos,

        estado_id

      )

      VALUES (?, ?, 1, ?)

      ON DUPLICATE KEY UPDATE

        aplica_todos = 1,

        estado_id =

          VALUES(estado_id),

        updated_at =

          CURRENT_TIMESTAMP

    `,

    [academiaId, planId, ESTADO_ACTIVO]
  );

  /*

   * SIN BENEFICIO nunca requiere

   * restricciones por tipo de pago.

   */

  const [planRows]: any = await conn.query(
    `

        SELECT

          id

        FROM academia_plan

        WHERE academia_id = ?

          AND plan_id = ?

        LIMIT 1

      `,

    [academiaId, planId]
  );

  const academiaPlanId = Number(planRows?.[0]?.id);

  if (Number.isInteger(academiaPlanId) && academiaPlanId > 0) {
    await conn.query(
      `

        DELETE

        FROM academia_plan_tipo_pago

        WHERE academia_id = ?

          AND academia_plan_id = ?

      `,

      [academiaId, academiaPlanId]
    );
  }

  return planId;
}

/* =========================================================

   BENEFICIOS INVALIDADOS POR TIPO DE PAGO

========================================================= */

async function deactivateInvalidBenefitScopes(conn: any, academiaId: number): Promise<void> {
  await conn.query(
    `

      UPDATE academia_plan_tipo_pago aptp

      INNER JOIN academia_tipo_pago atp

        ON atp.academia_id =

           aptp.academia_id

       AND atp.tipo_pago_id =

           aptp.tipo_pago_id

      SET

        aptp.estado_id = ?

      WHERE aptp.academia_id = ?

        AND atp.estado_id <> ?

    `,

    [ESTADO_INACTIVO_CONFIG, academiaId, ESTADO_ACTIVO]
  );
}

/* =========================================================

   ROUTER

========================================================= */

export default async function academias(app: FastifyInstance) {
  validateCryptoConfiguration();

  const onlySuper = [requireAuth, requireRoles([3])];

  const canManageLogo = [requireAuth, requireRoles([1, 3])];

  const canReadOwnAcademia = [requireAuth, requireRoles([1, 2, 3])];

  /* =======================================================

     HEALTH

  ======================================================= */

  app.get(
    "/health",

    {
      preHandler: onlySuper,
    },

    async () => ({
      module: "academias",

      status: "ready",

      timestamp: new Date().toISOString(),
    })
  );

  /* =======================================================
   LIST

   GET /api/academias
======================================================= */

  app.get(
    "/",
    {
      preHandler: onlySuper,
    },

    async (req, reply) => {
      try {
        const { limit, offset, q, estado_id, deporte_id } = ListQuery.parse((req as any).query);

        const where: string[] = [];
        const params: any[] = [];

        /* ---------------------------------------------------
         BÚSQUEDA
      --------------------------------------------------- */

        if (q) {
          const clean = String(q).trim();

          const numericRut = clean.replace(/\D/g, "");

          /*
           * RUT exacto:
           * búsqueda mediante blind index.
           */
          if (/^\d{7,8}$/.test(numericRut)) {
            where.push("a.rut_academia_idx = ?");

            params.push(rutBlindIndex(numericRut));
          } else {
            /*
             * Nombre exacto normalizado:
             * búsqueda mediante blind index.
             */
            const normalizedName = normalizeAcademiaNameForIndex(clean);

            where.push("a.nombre_idx = ?");

            params.push(blindIndex(normalizedName));
          }
        }

        /* ---------------------------------------------------
         ESTADO
      --------------------------------------------------- */

        if (estado_id !== undefined) {
          where.push("a.estado_id = ?");

          params.push(estado_id);
        }

        /* ---------------------------------------------------
         DEPORTE
      --------------------------------------------------- */

        if (deporte_id !== undefined) {
          where.push("a.deporte_id = ?");

          params.push(deporte_id);
        }

        const whereSql = where.length ? `WHERE ${where.join(" AND ")}` : "";

        const legacyColumns = await getAcademiaLegacyColumns();
        const legacySelect = legacyAcademiaSelect(legacyColumns);

        /* ---------------------------------------------------
         LISTADO

         IMPORTANTE:
         a.id DEBE formar parte del contrato público.

         Es necesario para:
         - React keys
         - seleccionar academia
         - editar
         - activar/desactivar
         - eliminar
         - logo
      --------------------------------------------------- */

        const [rows] = await db.query(
          `
            SELECT

              a.id,

              ${legacySelect},

              a.nombre_enc,
              a.nombre_idx,

              a.rut_academia_enc,
              a.rut_academia_idx,

              a.deporte_id,

              d.nombre
                AS deporte_nombre,

              a.direccion_enc,

              a.ciudad_comuna_id,

              a.email_enc,

              a.logo_mime,
              a.logo_updated_at,

              CASE
                WHEN a.logo_base64 IS NULL
                  THEN 0
                ELSE 1
              END AS tiene_logo,

              cc.ciudad_id,

              ci.nombre
                AS ciudad_nombre,

              cc.comuna_id,

              co.nombre
                AS comuna_nombre,

              co.region_id,

              r.nombre
                AS region_nombre,

              a.estado_id,

              ea.nombre
                AS estado_nombre,

              a.created_at,

              a.updated_at

            FROM academias a

            LEFT JOIN deportes d
              ON d.id =
                 a.deporte_id

            LEFT JOIN ciudad_comuna cc
              ON cc.id =
                 a.ciudad_comuna_id

            LEFT JOIN ciudades ci
              ON ci.id =
                 cc.ciudad_id

            LEFT JOIN comunas co
              ON co.id =
                 cc.comuna_id

            LEFT JOIN regiones r
              ON r.id =
                 co.region_id

            LEFT JOIN estado_academia ea
              ON ea.id =
                 a.estado_id

            ${whereSql}

            ORDER BY
              a.id DESC

            LIMIT ?
            OFFSET ?
          `,
          [...params, limit, offset]
        );

        /* ---------------------------------------------------
         TOTAL
      --------------------------------------------------- */

        const [countRows]: any = await db.query(
          `
            SELECT
              COUNT(*) AS total

            FROM academias a

            ${whereSql}
          `,
          params
        );

        /* ---------------------------------------------------
         RESPUESTA

         normalizeAcademiaOut():

         - conserva id;
         - descifra nombre;
         - descifra RUT;
         - descifra dirección;
         - descifra email;
         - elimina *_enc;
         - elimina *_idx.
      --------------------------------------------------- */

        return reply.send({
          ok: true,

          total: Number(countRows?.[0]?.total ?? 0),

          limit,

          offset,

          data: Array.isArray(rows) ? rows.map(normalizeAcademiaOut) : [],
        });
      } catch (error: any) {
        const parsed = mysqlError(error);

        return reply.code(parsed.status).send({
          ok: false,

          message: parsed.message,
        });
      }
    }
  );

  /* =======================================================

     GET BY ID

     GET /api/academias/:id

  ======================================================= */

  app.get(
    "/:id",

    {
      preHandler: canReadOwnAcademia,
    },

    async (req, reply) => {
      const paramsParsed = IdParam.safeParse((req as any).params);

      if (!paramsParsed.success) {
        return reply.code(400).send({
          ok: false,

          message: "ID inválido",
        });
      }

      try {
        const requestedId = paramsParsed.data.id;

        const role = extractRole(req);

        let academiaId = requestedId;

        /*

         * Admin / Staff solamente

         * pueden consultar su tenant.

         */

        if (role !== 3) {
          const effectiveAcademiaId = resolveAcademiaId(req);

          if (Number(requestedId) !== Number(effectiveAcademiaId)) {
            return reply.code(403).send({
              ok: false,

              message: "FORBIDDEN_ACADEMIA",
            });
          }

          academiaId = effectiveAcademiaId;
        }

        /* -----------------------------

           ACADEMIA

        ----------------------------- */

        const legacyColumns = await getAcademiaLegacyColumns();
        const legacySelect = legacyAcademiaSelect(legacyColumns);

        const [academiaRows]: any = await db.query(
          `

              SELECT

                a.id,

                ${legacySelect},

                a.nombre_enc,
                a.nombre_idx,

                a.rut_academia_enc,
                a.rut_academia_idx,

                a.deporte_id,

                d.nombre AS deporte_nombre,

                a.direccion_enc,

                a.ciudad_comuna_id,

                a.email_enc,
                a.logo_base64,
                a.logo_mime,
                a.logo_updated_at,

                cc.ciudad_id,

                ci.nombre

                  AS ciudad_nombre,

                cc.comuna_id,

                co.nombre

                  AS comuna_nombre,

                co.region_id,

                r.nombre

                  AS region_nombre,

                a.estado_id,

                ea.nombre

                  AS estado_nombre,

                a.created_at,

                a.updated_at

              FROM academias a

              LEFT JOIN deportes d

                ON d.id =

                   a.deporte_id

              LEFT JOIN ciudad_comuna cc

                ON cc.id =

                   a.ciudad_comuna_id

              LEFT JOIN ciudades ci

                ON ci.id =

                   cc.ciudad_id

              LEFT JOIN comunas co

                ON co.id =

                   cc.comuna_id

              LEFT JOIN regiones r

                ON r.id =

                   co.region_id

              LEFT JOIN estado_academia ea

                ON ea.id =

                   a.estado_id

              WHERE a.id = ?

              LIMIT 1

            `,

          [academiaId]
        );

        if (!academiaRows?.length) {
          return reply.code(404).send({
            ok: false,

            message: "Academia no encontrada",
          });
        }

        /* -----------------------------

           SUCURSALES

        ----------------------------- */

        const [sucursales]: any = await db.query(
          `

              SELECT

                id,

                academia_id,

                nombre

              FROM sucursales_real

              WHERE academia_id = ?

              ORDER BY

                id ASC

            `,

          [academiaId]
        );

        /* -----------------------------

           CATEGORÍAS

        ----------------------------- */

        const [categorias]: any = await db.query(
          `

              SELECT

                id,

                academia_id,

                nombre

              FROM categorias

              WHERE academia_id = ?

              ORDER BY

                nombre ASC,

                id ASC

            `,

          [academiaId]
        );

        /* -----------------------------

           TIPOS DE PAGO + TARIFAS

        ----------------------------- */

        const [tiposPago]: any = await db.query(
          `

              SELECT

                atp.id

                  AS relacion_id,

                atp.academia_id,

                tp.id

                  AS tipo_pago_id,

                tp.nombre,

                tp.descripcion,

                tp.estado_id

                  AS catalogo_estado_id,

                atp.estado_id,

                ta.id

                  AS tarifa_id,

                ta.monto,

                ta.estado_id

                  AS tarifa_estado_id,

                ta.vigencia_desde

                  AS tarifa_vigencia_desde,

                ta.vigencia_hasta

                  AS tarifa_vigencia_hasta,

                ta.es_vigente

                  AS tarifa_es_vigente,

                ta.created_at

                  AS tarifa_created_at,

                ta.updated_at

                  AS tarifa_updated_at

              FROM academia_tipo_pago atp

              INNER JOIN tipo_pago tp

                ON tp.id =

                   atp.tipo_pago_id

              LEFT JOIN tarifas_academia ta

                ON ta.academia_id =

                   atp.academia_id

               AND ta.tipo_pago_id =

                   atp.tipo_pago_id

               AND ta.es_vigente = 1

              WHERE atp.academia_id = ?

              ORDER BY

                atp.estado_id ASC,

                tp.nombre ASC,

                tp.id ASC

            `,

          [academiaId]
        );

        /* -----------------------------

           BENEFICIOS

        ----------------------------- */

        const [planesRows]: any = await db.query(
          `

              SELECT

                ap.id

                  AS relacion_id,

                ap.academia_id,

                pc.id

                  AS plan_id,

                pc.nombre,

                pc.descripcion,

                pc.estado_id

                  AS catalogo_estado_id,

                ap.aplica_todos,

                ap.estado_id,

                ap.created_at,

                ap.updated_at

              FROM academia_plan ap

              INNER JOIN planes_catalogo pc

                ON pc.id =

                   ap.plan_id

              WHERE ap.academia_id = ?

              ORDER BY

                ap.estado_id ASC,

                pc.nombre ASC,

                pc.id ASC

            `,

          [academiaId]
        );

        const planIds = (planesRows ?? [])

          .map((row: any) => Number(row.plan_id))

          .filter((id: number) => Number.isInteger(id) && id > 0);

        let reglasRows: any[] = [];

        if (planIds.length) {
          const placeholders = planIds.map(() => "?").join(", ");

          const [rows]: any = await db.query(
            `

                SELECT

                  pr.id,

                  pr.plan_id,

                  pr.tipo_beneficio,

                  pr.valor,

                  pr.estado_id,

                  pr.created_at,

                  pr.updated_at

                FROM plan_reglas pr

                WHERE pr.plan_id

                  IN (${placeholders})

                ORDER BY

                  pr.plan_id ASC,

                  pr.id ASC

              `,

            planIds
          );

          reglasRows = rows ?? [];
        }

        const academiaPlanIds = (planesRows ?? [])

          .map((row: any) => Number(row.relacion_id))

          .filter((id: number) => Number.isInteger(id) && id > 0);

        let scopesRows: any[] = [];

        if (academiaPlanIds.length) {
          const placeholders = academiaPlanIds.map(() => "?").join(", ");

          const [rows]: any = await db.query(
            `

                SELECT

                  aptp.id,

                  aptp.academia_id,

                  aptp.academia_plan_id,

                  aptp.tipo_pago_id,

                  tp.nombre

                    AS tipo_pago_nombre,

                  aptp.estado_id,

                  aptp.created_at,

                  aptp.updated_at

                FROM academia_plan_tipo_pago aptp

                INNER JOIN tipo_pago tp

                  ON tp.id =

                     aptp.tipo_pago_id

                WHERE aptp.academia_id = ?

                  AND aptp.academia_plan_id

                    IN (${placeholders})

                ORDER BY

                  aptp.academia_plan_id ASC,

                  tp.nombre ASC,

                  tp.id ASC

              `,

            [academiaId, ...academiaPlanIds]
          );

          scopesRows = rows ?? [];
        }

        const planes = (planesRows ?? []).map((plan: any) => ({
          ...plan,

          reglas: reglasRows.filter((regla: any) => Number(regla.plan_id) === Number(plan.plan_id)),

          tipos_pago:
            Number(plan.aplica_todos) === 1
              ? []
              : scopesRows.filter((scope: any) => Number(scope.academia_plan_id) === Number(plan.relacion_id)),
        }));

        return reply.send({
          ok: true,

          item: {
            ...normalizeAcademiaOut(academiaRows[0]),

            sucursales: sucursales ?? [],

            categorias: categorias ?? [],

            tipos_pago: tiposPago ?? [],

            planes,
          },
        });
      } catch (error: any) {
        const parsed = mysqlError(error);

        return reply.code(parsed.status).send({
          ok: false,

          message: parsed.message,
        });
      }
    }
  );

  /* =======================================================

     CREATE

     POST /api/academias

  ======================================================= */

  app.post(
    "/",

    {
      preHandler: onlySuper,
      bodyLimit: LOGO_BODY_LIMIT,
    },

    async (req, reply) => {
      const conn = await db.getConnection();

      let transactionStarted = false;

      try {
        const body = CreateSchema.parse(req.body);

        const nombre = normalizeName(body.nombre);

        const direccion = normalizeName(body.direccion);

        const email = normalizeEmail(body.email);
        const logoBase64 = body.logo_base64 ?? null;
        const logoMime = body.logo_mime ?? null;

        await validateCiudadComuna(conn, body.ciudad_comuna_id);

        const sucursales = body.sucursales.map(normalizeName);

        const categorias = body.categorias.map(normalizeName);

        const tiposPago = body.tipos_pago.map((item) => ({
          tipo_pago_id: Number(item.tipo_pago_id),

          monto: Number(item.monto),

          estado_id: Number(item.estado_id ?? ESTADO_ACTIVO),
        }));

        assertUniqueNames(sucursales, "sucursales");

        assertUniqueNames(categorias, "categorías");

        assertUniqueTiposPago(tiposPago);

        await validateTiposPagoCatalogo(
          conn,

          tiposPago.filter((item) => item.estado_id === ESTADO_ACTIVO).map((item) => item.tipo_pago_id)
        );

        /*

         * Verificación previa.

         */

        await getSinBeneficioPlanId(conn);

        /* -----------------------------

           RUT ÚNICO

        ----------------------------- */

        const [rutRows]: any = await conn.query(
          `

              SELECT

                id

              FROM academias

              WHERE rut_academia_idx = ?

              LIMIT 1

            `,

          [rutBlindIndex(body.rut_academia)]
        );

        if (rutRows?.length) {
          conflict("Ya existe una academia registrada con ese RUT");
        }

        /* -----------------------------

           TRANSACCIÓN

        ----------------------------- */

        await conn.beginTransaction();

        transactionStarted = true;

        /* -----------------------------

           1. ACADEMIA

        ----------------------------- */

        const [resultAcademia]: any = await conn.query(
          `

              INSERT INTO academias (
              nombre_enc,
              nombre_idx,
              rut_academia_enc,
              rut_academia_idx,
              deporte_id,
              direccion_enc,
              ciudad_comuna_id,
              email_enc,
              logo_base64,
              logo_mime,
              logo_updated_at,
              estado_id
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, IF(? IS NULL, NULL, NOW()), ?)

            `,

          [
            encryptNullable(nombre),
            blindIndex(normalizeAcademiaNameForIndex(nombre)),
            encryptRut(body.rut_academia),
            rutBlindIndex(body.rut_academia),
            body.deporte_id,
            encryptNullable(direccion),
            body.ciudad_comuna_id,
            encryptNullable(email),
            logoBase64,
            logoMime,
            logoBase64,
            body.estado_id,
          ]
        );

        const academiaId = Number(resultAcademia.insertId);

        if (!Number.isInteger(academiaId) || academiaId <= 0) {
          throw new Error("No fue posible obtener el ID de la academia creada");
        }

        /* -----------------------------

           2. SUCURSALES

        ----------------------------- */

        for (const nombreSucursal of sucursales) {
          await conn.query(
            `

              INSERT INTO sucursales_real (

                academia_id,

                nombre

              )

              VALUES (?, ?)

            `,

            [academiaId, nombreSucursal]
          );
        }

        /* -----------------------------

           3. CATEGORÍAS

        ----------------------------- */

        for (const nombreCategoria of categorias) {
          await conn.query(
            `

              INSERT INTO categorias (

                academia_id,

                nombre

              )

              VALUES (?, ?)

            `,

            [academiaId, nombreCategoria]
          );
        }

        /* -----------------------------

           4. TIPOS DE PAGO + TARIFAS

        ----------------------------- */

        for (const config of tiposPago) {
          await upsertTipoPagoAcademia(conn, academiaId, config.tipo_pago_id, config.estado_id);

          await syncTarifaAcademiaVersionada(conn, academiaId, config.tipo_pago_id, config.monto, config.estado_id);
        }

        /* -----------------------------

           5. SIN BENEFICIO

        ----------------------------- */

        await ensureSinBeneficio(conn, academiaId);

        await conn.commit();

        transactionStarted = false;

        /* -----------------------------

           RESPUESTA COMPLETA

        ----------------------------- */

        const [sucursalesCreadas]: any = await conn.query(
          `

              SELECT

                id,

                academia_id,

                nombre

              FROM sucursales_real

              WHERE academia_id = ?

              ORDER BY

                id ASC

            `,

          [academiaId]
        );

        const [categoriasCreadas]: any = await conn.query(
          `

              SELECT

                id,

                academia_id,

                nombre

              FROM categorias

              WHERE academia_id = ?

              ORDER BY

                nombre ASC,

                id ASC

            `,

          [academiaId]
        );

        const [tiposPagoCreados]: any = await conn.query(
          `

              SELECT

                atp.id

                  AS relacion_id,

                atp.academia_id,

                tp.id

                  AS tipo_pago_id,

                tp.nombre,

                tp.descripcion,

                atp.estado_id,

                ta.id

                  AS tarifa_id,

                ta.monto,

                ta.estado_id

                  AS tarifa_estado_id,

                ta.vigencia_desde

                  AS tarifa_vigencia_desde,

                ta.vigencia_hasta

                  AS tarifa_vigencia_hasta,

                ta.es_vigente

                  AS tarifa_es_vigente

              FROM academia_tipo_pago atp

              INNER JOIN tipo_pago tp

                ON tp.id =

                   atp.tipo_pago_id

              LEFT JOIN tarifas_academia ta

                ON ta.academia_id =

                   atp.academia_id

               AND ta.tipo_pago_id =

                   atp.tipo_pago_id

               AND ta.es_vigente = 1

              WHERE atp.academia_id = ?

              ORDER BY

                tp.nombre ASC

            `,

          [academiaId]
        );

        const [planesCreados]: any = await conn.query(
          `

              SELECT

                ap.id

                  AS relacion_id,

                ap.academia_id,

                pc.id

                  AS plan_id,

                pc.nombre,

                pc.descripcion,

                ap.aplica_todos,

                ap.estado_id

              FROM academia_plan ap

              INNER JOIN planes_catalogo pc

                ON pc.id =

                   ap.plan_id

              WHERE ap.academia_id = ?

              ORDER BY

                pc.nombre ASC

            `,

          [academiaId]
        );

        return reply.code(201).send({
          ok: true,

          message: "Academia creada correctamente",

          academia: {
            id: academiaId,

            nombre,

            rut_academia: body.rut_academia,

            deporte_id: body.deporte_id,

            direccion,

            ciudad_comuna_id: body.ciudad_comuna_id,

            email,
            logo_base64: logoBase64,
            logo_mime: logoMime,
            logo_updated_at: logoBase64 ? new Date().toISOString() : null,

            estado_id: body.estado_id,

            sucursales: sucursalesCreadas ?? [],

            categorias: categoriasCreadas ?? [],

            tipos_pago: tiposPagoCreados ?? [],

            /*

             * Normalmente:

             * SIN BENEFICIO.

             */

            planes: planesCreados ?? [],
          },
        });
      } catch (error: any) {
        if (transactionStarted) {
          try {
            await conn.rollback();
          } catch {}
        }

        const parsed = mysqlError(error);

        return reply.code(parsed.status).send({
          ok: false,

          message: parsed.message,
        });
      } finally {
        conn.release();
      }
    }
  );

  /* =======================================================
     LOGO
     GET /api/academias/:id/logo
     PUT /api/academias/:id/logo

     Admin:
     - solamente su academia efectiva.

     Superadmin:
     - cualquier academia.
  ======================================================= */

  app.get("/:id/logo", { preHandler: canReadOwnAcademia }, async (req, reply) => {
    const paramsParsed = IdParam.safeParse((req as any).params);

    if (!paramsParsed.success) {
      return reply.code(400).send({ ok: false, message: "ID inválido" });
    }

    try {
      const requestedId = paramsParsed.data.id;
      const role = extractRole(req);
      let academiaId = requestedId;

      if (role !== 3) {
        const effectiveAcademiaId = resolveAcademiaId(req);

        if (Number(requestedId) !== Number(effectiveAcademiaId)) {
          return reply.code(403).send({ ok: false, message: "FORBIDDEN_ACADEMIA" });
        }

        academiaId = effectiveAcademiaId;
      }

      const [rows]: any = await db.query(
        `
            SELECT
              id,
              logo_base64,
              logo_mime,
              logo_updated_at
            FROM academias
            WHERE id = ?
            LIMIT 1
          `,
        [academiaId]
      );

      if (!rows?.length) {
        return reply.code(404).send({ ok: false, message: "Academia no encontrada" });
      }

      return reply.send({ ok: true, item: rows[0] });
    } catch (error: any) {
      const parsed = mysqlError(error);
      return reply.code(parsed.status).send({ ok: false, message: parsed.message });
    }
  });

  app.put(
    "/:id/logo",
    {
      preHandler: canManageLogo,
      bodyLimit: LOGO_BODY_LIMIT,
    },
    async (req, reply) => {
      const paramsParsed = IdParam.safeParse((req as any).params);

      if (!paramsParsed.success) {
        return reply.code(400).send({ ok: false, message: "ID inválido" });
      }

      try {
        const body = LogoWriteSchema.parse(req.body);
        const requestedId = paramsParsed.data.id;
        const role = extractRole(req);
        let academiaId = requestedId;

        if (role !== 3) {
          const effectiveAcademiaId = resolveAcademiaId(req);

          if (Number(requestedId) !== Number(effectiveAcademiaId)) {
            return reply.code(403).send({ ok: false, message: "FORBIDDEN_ACADEMIA" });
          }

          academiaId = effectiveAcademiaId;
        }

        const [result]: any = await db.query(
          `
            UPDATE academias
            SET
              logo_base64 = ?,
              logo_mime = ?,
              logo_updated_at = ?
            WHERE id = ?
          `,
          [body.logo_base64, body.logo_mime, body.logo_base64 ? new Date() : null, academiaId]
        );

        if (!result?.affectedRows) {
          return reply.code(404).send({ ok: false, message: "Academia no encontrada" });
        }

        return reply.send({
          ok: true,
          updated: academiaId,
          logo_base64: body.logo_base64,
          logo_mime: body.logo_mime,
          logo_updated_at: body.logo_base64 ? new Date().toISOString() : null,
          message: body.logo_base64 ? "Logo actualizado correctamente" : "Logo eliminado correctamente",
        });
      } catch (error: any) {
        const parsed = mysqlError(error);
        return reply.code(parsed.status).send({ ok: false, message: parsed.message });
      }
    }
  );

  /* =======================================================

     UPDATE

     PUT /api/academias/:id

  ======================================================= */

  app.put(
    "/:id",

    {
      preHandler: onlySuper,
      bodyLimit: LOGO_BODY_LIMIT,
    },

    async (req, reply) => {
      const paramsParsed = IdParam.safeParse((req as any).params);

      if (!paramsParsed.success) {
        return reply.code(400).send({
          ok: false,

          message: "ID inválido",
        });
      }

      const academiaId = paramsParsed.data.id;

      const conn = await db.getConnection();

      let transactionStarted = false;

      try {
        const body = UpdateSchema.parse(req.body);

        if (
          body.nombre === undefined &&
          body.rut_academia === undefined &&
          body.deporte_id === undefined &&
          body.direccion === undefined &&
          body.ciudad_comuna_id === undefined &&
          body.email === undefined &&
          body.logo_base64 === undefined &&
          body.logo_mime === undefined &&
          body.estado_id === undefined &&
          body.sucursales === undefined &&
          body.categorias === undefined &&
          body.tipos_pago === undefined
        ) {
          badRequest("No hay campos para actualizar");
        }

        const [academiaRows]: any = await conn.query(
          `

              SELECT

                id

              FROM academias

              WHERE id = ?

              LIMIT 1

            `,

          [academiaId]
        );

        if (!academiaRows?.length) {
          return reply.code(404).send({
            ok: false,

            message: "Academia no encontrada",
          });
        }

        /* -----------------------------

           VALIDAR RUT

        ----------------------------- */

        if (body.rut_academia !== undefined) {
          const [rutRows]: any = await conn.query(
            `

                SELECT

                  id

                FROM academias

                WHERE rut_academia_idx = ?

                  AND id <> ?

                LIMIT 1

              `,

            [rutBlindIndex(body.rut_academia), academiaId]
          );

          if (rutRows?.length) {
            conflict("Ya existe otra academia registrada con ese RUT");
          }
        }

        if (body.ciudad_comuna_id !== undefined) {
          await validateCiudadComuna(conn, body.ciudad_comuna_id);
        }

        /* -----------------------------

           VALIDAR SUCURSALES

        ----------------------------- */

        if (body.sucursales) {
          assertUniqueNames(
            body.sucursales.map((item) => normalizeName(item.nombre)),

            "sucursales"
          );
        }

        /* -----------------------------

           VALIDAR CATEGORÍAS

        ----------------------------- */

        if (body.categorias) {
          assertUniqueNames(
            body.categorias.map((item) => normalizeName(item.nombre)),

            "categorías"
          );
        }

        /* -----------------------------

           VALIDAR TIPOS + TARIFAS

        ----------------------------- */

        let tiposPago:
          | Array<{
              tipo_pago_id: number;

              monto: number;

              estado_id: number;
            }>
          | undefined;

        if (body.tipos_pago) {
          tiposPago = body.tipos_pago.map((item) => ({
            tipo_pago_id: Number(item.tipo_pago_id),

            monto: Number(item.monto),

            estado_id: Number(item.estado_id ?? ESTADO_ACTIVO),
          }));

          assertUniqueTiposPago(tiposPago);

          await validateTiposPagoCatalogo(
            conn,

            tiposPago.filter((item) => item.estado_id === ESTADO_ACTIVO).map((item) => item.tipo_pago_id)
          );
        }

        await getSinBeneficioPlanId(conn);

        /* -----------------------------

           TRANSACCIÓN

        ----------------------------- */

        await conn.beginTransaction();

        transactionStarted = true;

        /* =================================================

           1. DATOS PRINCIPALES

        ================================================= */

        const sets: string[] = [];

        const updateParams: any[] = [];

        if (body.nombre !== undefined) {
          const nombre = normalizeName(body.nombre);

          sets.push("nombre_enc = ?");
          sets.push("nombre_idx = ?");

          updateParams.push(encryptNullable(nombre), blindIndex(normalizeAcademiaNameForIndex(nombre)));
        }

        if (body.rut_academia !== undefined) {
          sets.push("rut_academia_enc = ?");
          sets.push("rut_academia_idx = ?");

          updateParams.push(encryptRut(body.rut_academia), rutBlindIndex(body.rut_academia));
        }

        if (body.deporte_id !== undefined) {
          sets.push("deporte_id = ?");

          updateParams.push(body.deporte_id);
        }

        if (body.direccion !== undefined) {
          const direccion = normalizeName(body.direccion);

          sets.push("direccion_enc = ?");
          updateParams.push(encryptNullable(direccion));
        }

        if (body.ciudad_comuna_id !== undefined) {
          sets.push("ciudad_comuna_id = ?");

          updateParams.push(body.ciudad_comuna_id);
        }

        if (body.email !== undefined) {
          const email = normalizeEmail(body.email);

          sets.push("email_enc = ?");
          updateParams.push(encryptNullable(email));
        }

        if (body.logo_base64 !== undefined && body.logo_mime !== undefined) {
          sets.push("logo_base64 = ?");
          sets.push("logo_mime = ?");
          sets.push("logo_updated_at = ?");
          updateParams.push(body.logo_base64, body.logo_mime, body.logo_base64 ? new Date() : null);
        }

        if (body.estado_id !== undefined) {
          sets.push("estado_id = ?");

          updateParams.push(body.estado_id);
        }

        if (sets.length) {
          updateParams.push(academiaId);

          await conn.query(
            `

              UPDATE academias

              SET

                ${sets.join(", ")}

              WHERE id = ?

            `,

            updateParams
          );
        }

        /* =================================================

           2. SUCURSALES

        ================================================= */

        if (body.sucursales) {
          const [existingRows]: any = await conn.query(
            `

                SELECT

                  id,

                  nombre

                FROM sucursales_real

                WHERE academia_id = ?

                ORDER BY

                  id ASC

              `,

            [academiaId]
          );

          const existingIds = new Set<number>((existingRows ?? []).map((row: any) => Number(row.id)));

          const desiredIds = new Set<number>();

          for (const sucursal of body.sucursales) {
            const nombreSucursal = normalizeName(sucursal.nombre);

            if (sucursal.id) {
              const sucursalId = Number(sucursal.id);

              if (!existingIds.has(sucursalId)) {
                badRequest(`La sucursal ${sucursalId} no pertenece a esta academia`);
              }

              await conn.query(
                `

                  UPDATE sucursales_real

                  SET

                    nombre = ?

                  WHERE id = ?

                    AND academia_id = ?

                `,

                [nombreSucursal, sucursalId, academiaId]
              );

              desiredIds.add(sucursalId);
            } else {
              const [result]: any = await conn.query(
                `

                    INSERT INTO sucursales_real (

                      academia_id,

                      nombre

                    )

                    VALUES (?, ?)

                  `,

                [academiaId, nombreSucursal]
              );

              const newId = Number(result.insertId);

              if (!Number.isInteger(newId) || newId <= 0) {
                throw new Error("No fue posible crear la nueva sucursal");
              }

              desiredIds.add(newId);
            }
          }

          const removedIds = [...existingIds].filter((id) => !desiredIds.has(id));

          for (const sucursalId of removedIds) {
            await conn.query(
              `

                DELETE

                FROM sucursales_real

                WHERE academia_id = ?

                  AND id = ?

              `,

              [academiaId, sucursalId]
            );
          }
        }

        /* =================================================

           3. CATEGORÍAS

        ================================================= */

        if (body.categorias) {
          const [existingRows]: any = await conn.query(
            `

                SELECT

                  id,

                  nombre

                FROM categorias

                WHERE academia_id = ?

                ORDER BY

                  id ASC

              `,

            [academiaId]
          );

          const existingIds = new Set<number>((existingRows ?? []).map((row: any) => Number(row.id)));

          const desiredIds = new Set<number>();

          for (const categoria of body.categorias) {
            const nombreCategoria = normalizeName(categoria.nombre);

            if (categoria.id) {
              const categoriaId = Number(categoria.id);

              if (!existingIds.has(categoriaId)) {
                badRequest(`La categoría ${categoriaId} no pertenece a esta academia`);
              }

              await conn.query(
                `

                  UPDATE categorias

                  SET

                    nombre = ?

                  WHERE id = ?

                    AND academia_id = ?

                `,

                [nombreCategoria, categoriaId, academiaId]
              );

              desiredIds.add(categoriaId);
            } else {
              const [result]: any = await conn.query(
                `

                    INSERT INTO categorias (

                      academia_id,

                      nombre

                    )

                    VALUES (?, ?)

                  `,

                [academiaId, nombreCategoria]
              );

              const newId = Number(result.insertId);

              if (!Number.isInteger(newId) || newId <= 0) {
                throw new Error("No fue posible crear la nueva categoría");
              }

              desiredIds.add(newId);
            }
          }

          /*

           * Lista autoritativa.

           *

           * Categorías omitidas serán eliminadas.

           *

           * Si una categoría ya está siendo utilizada

           * por jugadores u otras entidades, la FK

           * RESTRICT impedirá su eliminación y hará

           * rollback de toda la operación.

           */

          const removedIds = [...existingIds].filter((id) => !desiredIds.has(id));

          for (const categoriaId of removedIds) {
            await conn.query(
              `

                DELETE

                FROM categorias

                WHERE academia_id = ?

                  AND id = ?

              `,

              [academiaId, categoriaId]
            );
          }
        }

        /* =================================================

           4. TIPOS DE PAGO + TARIFAS

        ================================================= */

        if (tiposPago) {
          /*

           * La lista enviada es autoritativa para disponibilidad,

           * pero nunca eliminamos historia financiera.

           */

          await deactivateOmittedTiposPago(
            conn,

            academiaId,

            tiposPago.map((item) => item.tipo_pago_id)
          );

          for (const config of tiposPago) {
            await upsertTipoPagoAcademia(conn, academiaId, config.tipo_pago_id, config.estado_id);

            await syncTarifaAcademiaVersionada(conn, academiaId, config.tipo_pago_id, config.monto, config.estado_id);
          }

          /*

           * Si un concepto fue deshabilitado,

           * sus scopes específicos de beneficios

           * tampoco deben permanecer activos.

           */

          await deactivateInvalidBenefitScopes(conn, academiaId);
        }

        /* =================================================

           5. GARANTIZAR SIN BENEFICIO

        ================================================= */

        await ensureSinBeneficio(conn, academiaId);

        /*

         * No modificamos ningún otro beneficio.

         *

         * planes.ts mantiene esa responsabilidad.

         */

        await conn.commit();

        transactionStarted = false;

        return reply.send({
          ok: true,

          updated: academiaId,

          message: "Academia actualizada correctamente",
        });
      } catch (error: any) {
        if (transactionStarted) {
          try {
            await conn.rollback();
          } catch {}
        }

        const parsed = mysqlError(error);

        return reply.code(parsed.status).send({
          ok: false,

          message: parsed.message,
        });
      } finally {
        conn.release();
      }
    }
  );

  /* =======================================================

     DELETE

     DELETE /api/academias/:id

  ======================================================= */

  app.delete(
    "/:id",

    {
      preHandler: onlySuper,
    },

    async (req, reply) => {
      const paramsParsed = IdParam.safeParse((req as any).params);

      if (!paramsParsed.success) {
        return reply.code(400).send({
          ok: false,

          message: "ID inválido",
        });
      }

      const academiaId = paramsParsed.data.id;

      const conn = await db.getConnection();

      let transactionStarted = false;

      try {
        const [academiaRows]: any = await conn.query(
          `

              SELECT

                id

              FROM academias

              WHERE id = ?

              LIMIT 1

            `,

          [academiaId]
        );

        if (!academiaRows?.length) {
          return reply.code(404).send({
            ok: false,

            message: "Academia no encontrada",
          });
        }

        await conn.beginTransaction();

        transactionStarted = true;

        /*

         * Nunca eliminamos catálogos globales:

         *

         * - tipo_pago

         * - planes_catalogo

         * - plan_reglas

         */

        /* -----------------------------

           1. SCOPES DE BENEFICIOS

        ----------------------------- */

        await conn.query(
          `

            DELETE

            FROM academia_plan_tipo_pago

            WHERE academia_id = ?

          `,

          [academiaId]
        );

        /* -----------------------------

           2. BENEFICIOS

        ----------------------------- */

        await conn.query(
          `

            DELETE

            FROM academia_plan

            WHERE academia_id = ?

          `,

          [academiaId]
        );

        /* -----------------------------

           3. TARIFAS

        ----------------------------- */

        await conn.query(
          `

            DELETE

            FROM tarifas_academia

            WHERE academia_id = ?

          `,

          [academiaId]
        );

        /* -----------------------------

           4. TIPOS DE PAGO

        ----------------------------- */

        await conn.query(
          `

            DELETE

            FROM academia_tipo_pago

            WHERE academia_id = ?

          `,

          [academiaId]
        );

        /* -----------------------------

           5. CATEGORÍAS

        ----------------------------- */

        await conn.query(
          `

            DELETE

            FROM categorias

            WHERE academia_id = ?

          `,

          [academiaId]
        );

        /* -----------------------------

           6. SUCURSALES

        ----------------------------- */

        await conn.query(
          `

            DELETE

            FROM sucursales_real

            WHERE academia_id = ?

          `,

          [academiaId]
        );

        /* -----------------------------

           7. ACADEMIA

        ----------------------------- */

        const [result]: any = await conn.query(
          `

              DELETE

              FROM academias

              WHERE id = ?

              LIMIT 1

            `,

          [academiaId]
        );

        if (Number(result?.affectedRows ?? 0) === 0) {
          throw new Error("Academia no encontrada");
        }

        await conn.commit();

        transactionStarted = false;

        return reply.send({
          ok: true,

          deleted: academiaId,

          message: "Academia eliminada correctamente",
        });
      } catch (error: any) {
        if (transactionStarted) {
          try {
            await conn.rollback();
          } catch {}
        }

        if (error?.code === "ER_ROW_IS_REFERENCED_2" || String(error?.code ?? "").includes("ER_ROW_IS_REFERENCED")) {
          return reply.code(409).send({
            ok: false,

            message:
              "La academia posee información operacional o histórica asociada y no puede eliminarse definitivamente. Desactívala si necesitas conservar sus registros.",
          });
        }

        const parsed = mysqlError(error);

        return reply.code(parsed.status).send({
          ok: false,

          message: parsed.message,
        });
      } finally {
        conn.release();
      }
    }
  );
}
