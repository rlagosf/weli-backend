import dotenv from "dotenv";

dotenv.config({
  path: ".env.production",
  override: true,
});

import {
  validateCryptoConfiguration,
  cryptoSelfTest,
  encryptRut,
  decryptRut,
  rutBlindIndex,
  encryptField,
  decryptField,
  blindIndex,
  isEncryptedValue,
} from "../services/crypto";

function testStoredUser(
  nombreUsuarioEnc: string,
  nombreUsuarioIdx: string
) {
  console.log("\n=== PRUEBA CONTRA USUARIO ALMACENADO ===");

  if (!isEncryptedValue(nombreUsuarioEnc)) {
    throw new Error(
      "TEST_USUARIO_ENC no posee el formato cifrado esperado."
    );
  }

  const decryptedUsername = decryptField(nombreUsuarioEnc);

  console.log("✅ nombre_usuario_enc pudo descifrarse");

  const normalizedUsername = decryptedUsername
    .trim()
    .toLowerCase();

  const calculatedIndex = blindIndex(normalizedUsername);

  const indexMatches =
    calculatedIndex === nombreUsuarioIdx.trim();

  console.log(
    "Blind index coincide:",
    indexMatches
  );

  console.log(
    "Índice almacenado:",
    nombreUsuarioIdx.trim()
  );

  console.log(
    "Índice calculado:",
    calculatedIndex
  );

  if (!indexMatches) {
    throw new Error(
      "WELI_DATA_INDEX_KEY no corresponde al blind index almacenado."
    );
  }

  console.log(
    "✅ WELI_DATA_ENCRYPTION_KEY corresponde al ciphertext almacenado."
  );

  console.log(
    "✅ WELI_DATA_INDEX_KEY corresponde al blind index almacenado."
  );

  console.log(
    "✅ Las claves criptográficas corresponden a este registro."
  );
}

function main() {
  console.log("=== WELI CRYPTO TEST ===");

  validateCryptoConfiguration();

  console.log(
    "✅ Configuración criptográfica válida"
  );

  cryptoSelfTest();

  console.log(
    "✅ Self-test correcto"
  );

  const rut = "12345678";

  const encryptedRutA = encryptRut(rut);
  const encryptedRutB = encryptRut(rut);

  const decryptedRut =
    decryptRut(encryptedRutA);

  const indexA =
    rutBlindIndex(rut);

  const indexB =
    rutBlindIndex(rut);

  console.log("\n--- RUT ---");

  console.log(
    "RUT original:",
    rut
  );

  console.log(
    "RUT cifrado A:",
    encryptedRutA
  );

  console.log(
    "RUT cifrado B:",
    encryptedRutB
  );

  console.log(
    "RUT descifrado:",
    decryptedRut
  );

  console.log("\n--- BLIND INDEX ---");

  console.log(
    "Index A:",
    indexA
  );

  console.log(
    "Index B:",
    indexB
  );

  console.log("\n--- VALIDACIONES ---");

  console.log(
    "Ciphertexts distintos:",
    encryptedRutA !== encryptedRutB
  );

  console.log(
    "Blind indexes iguales:",
    indexA === indexB
  );

  console.log(
    "RUT recuperado correctamente:",
    decryptedRut === rut
  );

  if (encryptedRutA === encryptedRutB) {
    throw new Error(
      "Los ciphertexts deberían ser distintos debido al IV aleatorio."
    );
  }

  if (indexA !== indexB) {
    throw new Error(
      "Los blind indexes deberían ser deterministas."
    );
  }

  if (decryptedRut !== rut) {
    throw new Error(
      "El RUT descifrado no coincide con el original."
    );
  }

  const nombre =
    "Jugador de Prueba";

  const encryptedName =
    encryptField(nombre);

  const decryptedName =
    decryptField(encryptedName);

  console.log("\n--- CAMPO GENÉRICO ---");

  console.log(
    "Nombre original:",
    nombre
  );

  console.log(
    "Nombre cifrado:",
    encryptedName
  );

  console.log(
    "Nombre descifrado:",
    decryptedName
  );

  if (decryptedName !== nombre) {
    throw new Error(
      "El campo genérico descifrado no coincide con el original."
    );
  }

  const storedEncryptedUsername =
    process.env.TEST_USUARIO_ENC?.trim();

  const storedUsernameIndex =
    process.env.TEST_USUARIO_IDX?.trim();

  if (
    storedEncryptedUsername &&
    storedUsernameIndex
  ) {
    testStoredUser(
      storedEncryptedUsername,
      storedUsernameIndex
    );
  } else {
    console.log(
      "\n=== PRUEBA CONTRA USUARIO ALMACENADO ==="
    );

    console.log(
      "ℹ️ TEST_USUARIO_ENC / TEST_USUARIO_IDX no configurados."
    );

    console.log(
      "ℹ️ Se omite la prueba contra datos existentes."
    );
  }

  console.log(
    "\n✅ PRUEBA FINALIZADA"
  );
}

try {
  main();
} catch (error) {
  console.error(
    "\n❌ FALLÓ LA PRUEBA CRIPTOGRÁFICA"
  );

  if (error instanceof Error) {
    console.error(
      error.name
    );

    console.error(
      error.message
    );
  } else {
    console.error(
      "Error desconocido"
    );
  }

  process.exit(1);
}
