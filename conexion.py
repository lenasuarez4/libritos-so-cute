
import oracledb
import os
from dotenv import load_dotenv

# Cargar credenciales privadas
load_dotenv()

DB_USER = os.getenv("DB_USER")
DB_PASSWORD = os.getenv("DB_PASSWORD")
DB_DSN = os.getenv("DB_DSN")


def conectar():

    try:
        conexion = oracledb.connect(
            user=DB_USER,
            password=DB_PASSWORD,
            dsn=DB_DSN
        )

        print("Conexion exitosa con Oracle")
        return conexion

    except oracledb.Error as error:
        print("Error de conexion:", error)
        return None


def comprobar_conexion():

    conexion = conectar()

    if conexion:
        try:
            cursor = conexion.cursor()

            cursor.execute("SELECT COUNT(*) FROM LIBROS")

            resultado = cursor.fetchone()

            print("Conexion correcta")
            print("Libros registrados:", resultado[0])

            cursor.close()

        finally:
            conexion.close()


if __name__ == "__main__":
    comprobar_conexion()
