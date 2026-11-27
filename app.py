import os
from functools import wraps

from flask import Flask, render_template, request, redirect, url_for, session, jsonify
from werkzeug.security import check_password_hash, generate_password_hash
from conexion import conectar

app = Flask(__name__)
app.secret_key = os.getenv("FLASK_SECRET_KEY", "cambia-esta-clave-en-env-antes-de-publicar")
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=False,  # True cuando el sitio esté publicado con HTTPS
)

ROLES_VALIDOS = {"ADMIN", "CLIENTE", "USUARIO"}


def requiere_login(func):
    @wraps(func)
    def wrapper(*args, **kwargs):
        if "id_usuario" not in session:
            if request.path.startswith("/api/"):
                return jsonify({"error": "Sesión no iniciada"}), 401
            return redirect(url_for("inicio"))
        return func(*args, **kwargs)
    return wrapper


@app.get("/")
def inicio():
    return render_template("libritos.html")


@app.get("/biblioteca")
@requiere_login
def biblioteca():
    return render_template("libritos.html")


@app.post("/login")
def procesar_login():
    datos = request.get_json(silent=True) or request.form
    usuario = str(datos.get("usuario", "")).strip().lower()
    password = str(datos.get("password", ""))

    if not usuario or not password:
        return jsonify({"ok": False, "error": "Escribe tu usuario y contraseña."}), 400

    conn = conectar()
    if conn is None:
        return jsonify({"ok": False, "error": "No se pudo conectar con Oracle. Revisa tu conexión."}), 503

    cur = None
    try:
        cur = conn.cursor()
        cur.execute(
            """
            SELECT ID_USUARIO, NOMBRE_USUARIO, NOMBRE_COMPLETO,
                   PASSWORD_HASH, ROL, ACTIVO, ID_LECTOR
            FROM USUARIOS
            WHERE LOWER(NOMBRE_USUARIO) = :usuario
            """,
            {"usuario": usuario},
        )
        fila = cur.fetchone()

        if not fila:
            return jsonify({"ok": False, "error": "Usuario o contraseña incorrectos."}), 401

        id_usuario, nombre_usuario, nombre_completo, password_hash, rol, activo, id_lector = fila
        if int(activo) != 1 or str(rol).upper() not in ROLES_VALIDOS:
            return jsonify({"ok": False, "error": "Cuenta inactiva o rol no reconocido."}), 403

        if not check_password_hash(password_hash, password):
            return jsonify({"ok": False, "error": "Usuario o contraseña incorrectos."}), 401

        session.clear()
        session["id_usuario"] = int(id_usuario)
        session["usuario"] = str(nombre_usuario)
        session["nombre"] = str(nombre_completo)
        session["rol"] = str(rol).upper()
        session["id_lector"] = int(id_lector) if id_lector is not None else None

        return jsonify({
            "ok": True,
            "sesion": {
                "id": session["id_usuario"],
                "id_usuario": session["id_usuario"],
                "usuario": session["usuario"],
                "nombre": session["nombre"],
                "rol": session["rol"],
                "idLector": session["id_lector"],
                "id_lector": session["id_lector"],
            },
        })
    except Exception as error:
        app.logger.exception("Error validando inicio de sesión")
        return jsonify({"ok": False, "error": "Error al validar el acceso en Oracle: " + str(error)}), 500
    finally:
        if cur:
            cur.close()
        conn.close()


@app.get("/api/sesion")
@requiere_login
def api_sesion():
    return jsonify({
        "id_usuario": session["id_usuario"],
        "usuario": session["usuario"],
        "nombre": session["nombre"],
        "rol": session["rol"],
        "id_lector": session.get("id_lector"),
    })


@app.post("/logout")
def logout():
    session.clear()
    return jsonify({"ok": True})


# Endpoints de consulta de datos Oracle. Se limitan por rol.
CONSULTAS = {
    "libros": (
        "SELECT ID_LIBRO, TITULO, ISBN, AUTOR, CATEGORIA, EDITORIAL, ANIO_PUBLICACION FROM LIBROS ORDER BY ID_LIBRO",
        {"ADMIN", "CLIENTE", "USUARIO"},
    ),
    "lectores": (
        "SELECT ID_LECTOR, NOMBRE, APELLIDO, TELEFONO, CORREO, DIRECCION, FECHA_REGISTRO FROM LECTORES ORDER BY ID_LECTOR",
        {"ADMIN", "CLIENTE"},
    ),
    "ejemplares": (
        "SELECT ID_EJEMPLAR, ID_LIBRO, ESTADO, PROCEDENCIA, FECHA_INGRESO FROM EJEMPLARES ORDER BY ID_EJEMPLAR",
        {"ADMIN", "CLIENTE", "USUARIO"},
    ),
    "prestamos": (
        "SELECT ID_PRESTAMO, ID_EJEMPLAR, ID_LECTOR, FECHA_PRESTAMO, FECHA_LIMITE, ESTADO FROM PRESTAMOS ORDER BY ID_PRESTAMO DESC",
        {"ADMIN", "CLIENTE"},
    ),
    "devoluciones": (
        "SELECT ID_DEVOLUCION, ID_PRESTAMO, FECHA_DEVOLUCION, OBSERVACIONES FROM DEVOLUCIONES ORDER BY ID_DEVOLUCION DESC",
        {"ADMIN", "CLIENTE"},
    ),
    "donaciones": (
        "SELECT ID_DONACION, ID_LIBRO, DONANTE, CANTIDAD, FECHA_DONACION, OBSERVACIONES FROM DONACIONES ORDER BY ID_DONACION DESC",
        {"ADMIN", "CLIENTE"},
    ),
    "movimientos": (
        "SELECT ID_MOVIMIENTO, ID_EJEMPLAR, TIPO_MOVIMIENTO, FECHA_MOVIMIENTO, DESCRIPCION FROM MOVIMIENTOS ORDER BY ID_MOVIMIENTO DESC",
        {"ADMIN", "CLIENTE"},
    ),
    "usuarios": (
        "SELECT ID_USUARIO, NOMBRE_USUARIO, NOMBRE_COMPLETO, CORREO, ROL, ACTIVO, ID_LECTOR, FECHA_CREACION FROM USUARIOS ORDER BY ID_USUARIO",
        {"ADMIN"},
    ),
}


@app.get("/api/datos/<tabla>")
@requiere_login
def api_datos(tabla):
    config = CONSULTAS.get(tabla.lower())
    if not config:
        return jsonify({"error": "Tabla no permitida"}), 404
    sql, roles = config
    if session.get("rol") not in roles:
        return jsonify({"error": "No tienes permiso para consultar estos datos."}), 403

    conn = conectar()
    if conn is None:
        return jsonify({"error": "No se pudo conectar con Oracle."}), 503
    cur = None
    try:
        cur = conn.cursor()
        cur.execute(sql)
        columnas = [col[0].lower() for col in cur.description]
        filas = []
        for registro in cur.fetchall():
            filas.append({
                columna: valor.isoformat() if hasattr(valor, "isoformat") else valor
                for columna, valor in zip(columnas, registro)
            })
        return jsonify(filas)
    except Exception:
        app.logger.exception("Error consultando tabla %s", tabla)
        return jsonify({"error": "No se pudieron consultar los datos de Oracle."}), 500
    finally:
        if cur:
            cur.close()
        conn.close()


# CRUD REAL DEL CATALOGO DE LIBROS EN ORACLE
ROLES_LIBROS_ESCRITURA = {"ADMIN", "CLIENTE"}

def permiso_libros(escritura=False, eliminar=False):
    rol = session.get("rol")
    if eliminar and rol != "ADMIN":
        return False
    if escritura and rol not in ROLES_LIBROS_ESCRITURA:
        return False
    return rol in {"ADMIN", "CLIENTE", "USUARIO"}

@app.post("/api/libros")
@requiere_login
def crear_libro():
    if not permiso_libros(escritura=True):
        return jsonify({"error": "No tienes permiso para registrar libros."}), 403
    datos = request.get_json(silent=True) or {}
    titulo = str(datos.get("titulo", "")).strip()
    autor = str(datos.get("autor", "")).strip()
    if not titulo or not autor:
        return jsonify({"error": "Título y autor son obligatorios."}), 400
    try:
        anio = int(datos["anio"]) if datos.get("anio") not in (None, "") else None
    except (TypeError, ValueError):
        return jsonify({"error": "El año debe ser numérico."}), 400
    conn = conectar()
    if conn is None:
        return jsonify({"error": "No se pudo conectar con Oracle."}), 503
    cur = None
    try:
        cur = conn.cursor()
        cur.execute("SELECT NVL(MAX(ID_LIBRO), 0) + 1 FROM LIBROS")
        nuevo_id = cur.fetchone()[0]
        cur.execute("""
            INSERT INTO LIBROS
                (ID_LIBRO, TITULO, ISBN, AUTOR, CATEGORIA, EDITORIAL, ANIO_PUBLICACION)
            VALUES (:id, :titulo, :isbn, :autor, :categoria, :editorial, :anio)
        """, {
            "id": nuevo_id, "titulo": titulo,
            "isbn": datos.get("isbn") or None, "autor": autor,
            "categoria": datos.get("categoria") or None,
            "editorial": datos.get("editorial") or None, "anio": anio
        })
        conn.commit()
        return jsonify({"ok": True, "id": int(nuevo_id), "mensaje": "Libro guardado en Oracle."}), 201
    except Exception as error:
        conn.rollback()
        app.logger.exception("No se pudo insertar libro")
        return jsonify({"error": "Oracle no pudo guardar el libro: " + str(error)}), 500
    finally:
        if cur: cur.close()
        conn.close()

@app.put("/api/libros/<int:id_libro>")
@requiere_login
def actualizar_libro_oracle(id_libro):
    if not permiso_libros(escritura=True):
        return jsonify({"error": "No tienes permiso para modificar libros."}), 403
    datos = request.get_json(silent=True) or {}
    titulo = str(datos.get("titulo", "")).strip()
    autor = str(datos.get("autor", "")).strip()
    if not titulo or not autor:
        return jsonify({"error": "Título y autor son obligatorios."}), 400
    try:
        anio = int(datos["anio"]) if datos.get("anio") not in (None, "") else None
    except (TypeError, ValueError):
        return jsonify({"error": "El año debe ser numérico."}), 400
    conn = conectar()
    if conn is None: return jsonify({"error": "No se pudo conectar con Oracle."}), 503
    cur = None
    try:
        cur = conn.cursor()
        cur.execute("""UPDATE LIBROS SET TITULO=:titulo, ISBN=:isbn, AUTOR=:autor,
            CATEGORIA=:categoria, EDITORIAL=:editorial, ANIO_PUBLICACION=:anio
            WHERE ID_LIBRO=:id""", {
            "titulo": titulo, "isbn": datos.get("isbn") or None, "autor": autor,
            "categoria": datos.get("categoria") or None,
            "editorial": datos.get("editorial") or None, "anio": anio, "id": id_libro
        })
        if cur.rowcount == 0:
            conn.rollback(); return jsonify({"error": "No existe ese libro."}), 404
        conn.commit()
        return jsonify({"ok": True, "mensaje": "Libro actualizado en Oracle."})
    except Exception as error:
        conn.rollback(); app.logger.exception("No se pudo actualizar libro")
        return jsonify({"error": "Oracle no pudo actualizar el libro: " + str(error)}), 500
    finally:
        if cur: cur.close()
        conn.close()

@app.delete("/api/libros/<int:id_libro>")
@requiere_login
def eliminar_libro_oracle(id_libro):
    if not permiso_libros(eliminar=True):
        return jsonify({"error": "Solo ADMIN puede eliminar libros."}), 403
    conn = conectar()
    if conn is None: return jsonify({"error": "No se pudo conectar con Oracle."}), 503
    cur = None
    try:
        cur = conn.cursor()
        cur.execute("DELETE FROM LIBROS WHERE ID_LIBRO=:id", {"id": id_libro})
        if cur.rowcount == 0:
            conn.rollback(); return jsonify({"error": "No existe ese libro."}), 404
        conn.commit()
        return jsonify({"ok": True, "mensaje": "Libro eliminado de Oracle."})
    except Exception as error:
        conn.rollback(); app.logger.exception("No se pudo eliminar libro")
        return jsonify({"error": "No se pudo eliminar. Puede tener ejemplares o donaciones relacionados. " + str(error)}), 409
    finally:
        if cur: cur.close()
        conn.close()


# OPERACIONES TRANSACCIONALES PARA LOS DEMAS MODULOS

def _json_error(msg, code=400):
    return jsonify({"error": msg}), code

def _nuevo_id(cur, tabla, columna):
    cur.execute(f"SELECT NVL(MAX({columna}),0)+1 FROM {tabla}")
    return int(cur.fetchone()[0])

def _solo_roles(*roles):
    return session.get("rol") in set(roles)

@app.post("/api/lectores")
@requiere_login
def crear_lector():
    if not _solo_roles("ADMIN", "CLIENTE"): return _json_error("Sin permiso para registrar lectores.",403)
    d=request.get_json(silent=True) or {}; nombre=str(d.get('nombre','')).strip(); apellido=str(d.get('apellido','')).strip()
    if not nombre or not apellido: return _json_error("Nombre y apellido son obligatorios.")
    conn=conectar(); cur=None
    if conn is None: return _json_error("No se pudo conectar con Oracle.",503)
    try:
        cur=conn.cursor(); nuevo=_nuevo_id(cur,'LECTORES','ID_LECTOR')
        cur.execute("INSERT INTO LECTORES (ID_LECTOR,NOMBRE,APELLIDO,TELEFONO,CORREO,DIRECCION,FECHA_REGISTRO) VALUES (:id,:n,:a,:t,:c,:d,SYSDATE)",{"id":nuevo,"n":nombre,"a":apellido,"t":d.get('telefono') or None,"c":d.get('correo') or None,"d":d.get('direccion') or None})
        conn.commit(); return jsonify(ok=True,id=nuevo,mensaje="Lector guardado en Oracle."),201
    except Exception as e:
        conn.rollback(); app.logger.exception('crear lector'); return _json_error("No se pudo guardar el lector: "+str(e),500)
    finally:
        if cur: cur.close()
        conn.close()

@app.put('/api/lectores/<int:ident>')
@requiere_login
def editar_lector(ident):
    if not _solo_roles('ADMIN','CLIENTE'): return _json_error('Sin permiso para modificar lectores.',403)
    d=request.get_json(silent=True) or {}; n=str(d.get('nombre','')).strip(); a=str(d.get('apellido','')).strip()
    if not n or not a: return _json_error('Nombre y apellido son obligatorios.')
    conn=conectar(); cur=None
    if conn is None: return _json_error('No se pudo conectar con Oracle.',503)
    try:
        cur=conn.cursor(); cur.execute('UPDATE LECTORES SET NOMBRE=:n,APELLIDO=:a,TELEFONO=:t,CORREO=:c,DIRECCION=:d WHERE ID_LECTOR=:id',{'n':n,'a':a,'t':d.get('telefono') or None,'c':d.get('correo') or None,'d':d.get('direccion') or None,'id':ident})
        if not cur.rowcount: conn.rollback(); return _json_error('No existe ese lector.',404)
        conn.commit(); return jsonify(ok=True,mensaje='Lector actualizado en Oracle.')
    except Exception as e:
        conn.rollback(); return _json_error('No se pudo actualizar: '+str(e),500)
    finally:
        if cur: cur.close()
        conn.close()

@app.delete('/api/lectores/<int:ident>')
@requiere_login
def borrar_lector(ident):
    if not _solo_roles('ADMIN'): return _json_error('Solo ADMIN puede eliminar lectores.',403)
    conn=conectar(); cur=None
    if conn is None: return _json_error('No se pudo conectar con Oracle.',503)
    try:
        cur=conn.cursor(); cur.execute('SELECT COUNT(*) FROM PRESTAMOS WHERE ID_LECTOR=:id',{'id':ident})
        if cur.fetchone()[0]: return _json_error('No se puede eliminar: tiene préstamos en el historial.',409)
        cur.execute('DELETE FROM LECTORES WHERE ID_LECTOR=:id',{'id':ident})
        if not cur.rowcount: conn.rollback(); return _json_error('No existe ese lector.',404)
        conn.commit(); return jsonify(ok=True,mensaje='Lector eliminado de Oracle.')
    except Exception as e:
        conn.rollback(); return _json_error('No se pudo eliminar: '+str(e),409)
    finally:
        if cur: cur.close()
        conn.close()

@app.post('/api/prestamos')
@requiere_login
def crear_prestamo():
    if not _solo_roles('ADMIN','CLIENTE'): return _json_error('Sin permiso para registrar préstamos.',403)
    d=request.get_json(silent=True) or {}
    try: ie=int(d.get('id_ejemplar')); il=int(d.get('id_lector')); limite=str(d.get('fecha_limite',''))[:10]
    except: return _json_error('Selecciona ejemplar, lector y fecha límite.')
    if not limite: return _json_error('La fecha límite es obligatoria.')
    conn=conectar(); cur=None
    if conn is None: return _json_error('No se pudo conectar con Oracle.',503)
    try:
        cur=conn.cursor(); cur.execute("SELECT ESTADO FROM EJEMPLARES WHERE ID_EJEMPLAR=:id FOR UPDATE",{'id':ie}); row=cur.fetchone()
        if not row: return _json_error('No existe el ejemplar.',404)
        if str(row[0]).upper()!='DISPONIBLE': return _json_error('El ejemplar no está disponible.',409)
        cur.execute('SELECT COUNT(*) FROM LECTORES WHERE ID_LECTOR=:id',{'id':il})
        if not cur.fetchone()[0]: return _json_error('No existe el lector.',404)
        nuevo=_nuevo_id(cur,'PRESTAMOS','ID_PRESTAMO')
        cur.execute("INSERT INTO PRESTAMOS (ID_PRESTAMO,ID_EJEMPLAR,ID_LECTOR,FECHA_PRESTAMO,FECHA_LIMITE,ESTADO) VALUES (:id,:ie,:il,SYSDATE,TO_DATE(:lim,'YYYY-MM-DD'),'ACTIVO')",{'id':nuevo,'ie':ie,'il':il,'lim':limite})
        cur.execute("UPDATE EJEMPLARES SET ESTADO='PRESTADO' WHERE ID_EJEMPLAR=:id",{'id':ie})
        mov=_nuevo_id(cur,'MOVIMIENTOS','ID_MOVIMIENTO')
        cur.execute("INSERT INTO MOVIMIENTOS (ID_MOVIMIENTO,ID_EJEMPLAR,TIPO_MOVIMIENTO,FECHA_MOVIMIENTO,DESCRIPCION) VALUES (:id,:ie,'PRESTAMO',SYSDATE,:desc)",{'id':mov,'ie':ie,'desc':'Préstamo a lector ID '+str(il)})
        conn.commit(); return jsonify(ok=True,id=nuevo,mensaje='Préstamo registrado en Oracle.'),201
    except Exception as e:
        conn.rollback(); return _json_error('No se pudo registrar el préstamo: '+str(e),500)
    finally:
        if cur: cur.close()
        conn.close()

@app.post('/api/devoluciones')
@requiere_login
def crear_devolucion():
    if not _solo_roles('ADMIN','CLIENTE'): return _json_error('Sin permiso para registrar devoluciones.',403)
    d=request.get_json(silent=True) or {}
    try: ip=int(d.get('id_prestamo'))
    except: return _json_error('Selecciona un préstamo activo.')
    conn=conectar(); cur=None
    if conn is None: return _json_error('No se pudo conectar con Oracle.',503)
    try:
        cur=conn.cursor(); cur.execute("SELECT ID_EJEMPLAR,ESTADO FROM PRESTAMOS WHERE ID_PRESTAMO=:id FOR UPDATE",{'id':ip}); row=cur.fetchone()
        if not row: return _json_error('No existe ese préstamo.',404)
        ie,estado=row
        if str(estado).upper()!='ACTIVO': return _json_error('El préstamo ya no está activo.',409)
        nuevo=_nuevo_id(cur,'DEVOLUCIONES','ID_DEVOLUCION')
        cur.execute("INSERT INTO DEVOLUCIONES (ID_DEVOLUCION,ID_PRESTAMO,FECHA_DEVOLUCION,OBSERVACIONES) VALUES (:id,:ip,SYSDATE,:obs)",{'id':nuevo,'ip':ip,'obs':d.get('observaciones') or None})
        cur.execute("UPDATE PRESTAMOS SET ESTADO='DEVUELTO' WHERE ID_PRESTAMO=:id",{'id':ip})
        cur.execute("UPDATE EJEMPLARES SET ESTADO='DISPONIBLE' WHERE ID_EJEMPLAR=:id",{'id':ie})
        mov=_nuevo_id(cur,'MOVIMIENTOS','ID_MOVIMIENTO')
        cur.execute("INSERT INTO MOVIMIENTOS (ID_MOVIMIENTO,ID_EJEMPLAR,TIPO_MOVIMIENTO,FECHA_MOVIMIENTO,DESCRIPCION) VALUES (:id,:ie,'DEVOLUCION',SYSDATE,:desc)",{'id':mov,'ie':ie,'desc':'Devolución del préstamo ID '+str(ip)})
        conn.commit(); return jsonify(ok=True,id=nuevo,mensaje='Devolución registrada en Oracle.'),201
    except Exception as e:
        conn.rollback(); return _json_error('No se pudo registrar la devolución: '+str(e),500)
    finally:
        if cur: cur.close()
        conn.close()

@app.post('/api/donaciones')
@requiere_login
def crear_donacion():
    if not _solo_roles('ADMIN','CLIENTE'): return _json_error('Sin permiso para registrar donaciones.',403)
    d=request.get_json(silent=True) or {}; donante=str(d.get('donante','')).strip()
    try: il=int(d.get('id_libro')); cantidad=int(d.get('cantidad'))
    except: return _json_error('Libro y cantidad son obligatorios.')
    if not donante or cantidad<1: return _json_error('Donante y cantidad válida son obligatorios.')
    conn=conectar(); cur=None
    if conn is None: return _json_error('No se pudo conectar con Oracle.',503)
    try:
        cur=conn.cursor(); cur.execute('SELECT COUNT(*) FROM LIBROS WHERE ID_LIBRO=:id',{'id':il})
        if not cur.fetchone()[0]: return _json_error('No existe ese libro.',404)
        nuevo=_nuevo_id(cur,'DONACIONES','ID_DONACION')
        cur.execute("INSERT INTO DONACIONES (ID_DONACION,ID_LIBRO,DONANTE,CANTIDAD,FECHA_DONACION,OBSERVACIONES) VALUES (:id,:il,:don,:cant,SYSDATE,:obs)",{'id':nuevo,'il':il,'don':donante,'cant':cantidad,'obs':d.get('observaciones') or None})
        for _ in range(cantidad):
            ie=_nuevo_id(cur,'EJEMPLARES','ID_EJEMPLAR')
            cur.execute("INSERT INTO EJEMPLARES (ID_EJEMPLAR,ID_LIBRO,ESTADO,PROCEDENCIA,FECHA_INGRESO) VALUES (:id,:il,'DISPONIBLE','DONACION',SYSDATE)",{'id':ie,'il':il})
            mov=_nuevo_id(cur,'MOVIMIENTOS','ID_MOVIMIENTO')
            cur.execute("INSERT INTO MOVIMIENTOS (ID_MOVIMIENTO,ID_EJEMPLAR,TIPO_MOVIMIENTO,FECHA_MOVIMIENTO,DESCRIPCION) VALUES (:id,:ie,'ENTRADA',SYSDATE,:desc)",{'id':mov,'ie':ie,'desc':'Ingreso por donación de '+donante})
        conn.commit(); return jsonify(ok=True,id=nuevo,mensaje='Donación y ejemplares guardados en Oracle.'),201
    except Exception as e:
        conn.rollback(); return _json_error('No se pudo registrar la donación: '+str(e),500)
    finally:
        if cur: cur.close()
        conn.close()



# ADMINISTRACION DE USUARIOS: todas las operaciones se guardan en Oracle.
def _solo_admin():
    return session.get("rol") == "ADMIN"

@app.post("/api/usuarios")
@requiere_login
def crear_usuario():
    if not _solo_admin(): return jsonify(error="Solo un administrador puede crear usuarios."), 403
    d = request.get_json(silent=True) or {}
    usuario = str(d.get("usuario", "")).strip().lower()
    nombre = str(d.get("nombre", "")).strip()
    correo = str(d.get("correo", "")).strip() or None
    password = str(d.get("password", ""))
    rol = str(d.get("rol", "USUARIO")).upper()
    activo = 1 if str(d.get("activo", "1")) in ("1", "true", "True") else 0
    id_lector = d.get("id_lector") or None
    if len(usuario) < 3 or any(c.isspace() for c in usuario): return jsonify(error="El usuario debe tener al menos 3 caracteres y sin espacios."), 400
    if not nombre or len(password) < 4: return jsonify(error="Nombre y contraseña (mínimo 4 caracteres) son obligatorios."), 400
    if rol not in ROLES_VALIDOS: return jsonify(error="Rol no válido."), 400
    if rol == "USUARIO" and not id_lector: return jsonify(error="Vincula un lector para el rol USUARIO."), 400
    if rol != "USUARIO": id_lector = None
    conn=conectar(); cur=None
    if conn is None: return jsonify(error="No se pudo conectar con Oracle."),503
    try:
        cur=conn.cursor()
        cur.execute("SELECT COUNT(*) FROM USUARIOS WHERE LOWER(NOMBRE_USUARIO)=:u", {"u":usuario})
        if cur.fetchone()[0]: return jsonify(error="Ese nombre de usuario ya existe."),409
        if id_lector:
            cur.execute("SELECT COUNT(*) FROM LECTORES WHERE ID_LECTOR=:id", {"id":int(id_lector)})
            if not cur.fetchone()[0]: return jsonify(error="El lector seleccionado no existe."),400
        cur.execute("INSERT INTO USUARIOS (NOMBRE_USUARIO,NOMBRE_COMPLETO,CORREO,PASSWORD_HASH,ROL,ACTIVO,ID_LECTOR,FECHA_CREACION) VALUES (:u,:n,:c,:p,:r,:a,:l,SYSDATE)",
                    {"u":usuario,"n":nombre,"c":correo,"p":generate_password_hash(password),"r":rol,"a":activo,"l":int(id_lector) if id_lector else None})
        conn.commit()
        return jsonify(ok=True,mensaje="Usuario creado y guardado en Oracle."),201
    except Exception as e:
        conn.rollback(); app.logger.exception("Error creando usuario")
        return jsonify(error="No se pudo crear el usuario: "+str(e)),500
    finally:
        if cur: cur.close()
        conn.close()

@app.put("/api/usuarios/<int:id_usuario>")
@requiere_login
def actualizar_usuario(id_usuario):
    if not _solo_admin(): return jsonify(error="Solo un administrador puede modificar usuarios."),403
    d=request.get_json(silent=True) or {}
    usuario=str(d.get("usuario","")).strip().lower(); nombre=str(d.get("nombre","")).strip()
    correo=str(d.get("correo","")).strip() or None; password=str(d.get("password", ""))
    rol=str(d.get("rol","USUARIO")).upper(); activo=1 if str(d.get("activo","1")) in ("1","true","True") else 0
    id_lector=d.get("id_lector") or None
    if len(usuario)<3 or any(c.isspace() for c in usuario) or not nombre: return jsonify(error="Usuario y nombre válidos son obligatorios."),400
    if password and len(password)<4: return jsonify(error="La contraseña debe tener al menos 4 caracteres."),400
    if rol not in ROLES_VALIDOS: return jsonify(error="Rol no válido."),400
    if rol=="USUARIO" and not id_lector: return jsonify(error="Vincula un lector para el rol USUARIO."),400
    if rol!="USUARIO": id_lector=None
    if id_usuario==session.get("id_usuario") and (rol!="ADMIN" or not activo): return jsonify(error="No puedes quitarte el rol ADMIN ni desactivar tu propia cuenta."),400
    conn=conectar(); cur=None
    if conn is None: return jsonify(error="No se pudo conectar con Oracle."),503
    try:
        cur=conn.cursor()
        cur.execute("SELECT ROL,ACTIVO FROM USUARIOS WHERE ID_USUARIO=:id",{"id":id_usuario}); actual=cur.fetchone()
        if not actual: return jsonify(error="Usuario no encontrado."),404
        cur.execute("SELECT COUNT(*) FROM USUARIOS WHERE LOWER(NOMBRE_USUARIO)=:u AND ID_USUARIO<>:id",{"u":usuario,"id":id_usuario})
        if cur.fetchone()[0]: return jsonify(error="Ese nombre de usuario ya existe."),409
        if str(actual[0]).upper()=="ADMIN" and int(actual[1])==1 and (rol!="ADMIN" or not activo):
            cur.execute("SELECT COUNT(*) FROM USUARIOS WHERE UPPER(ROL)='ADMIN' AND ACTIVO=1")
            if cur.fetchone()[0]<=1: return jsonify(error="Debe existir al menos un administrador activo."),400
        if id_lector:
            cur.execute("SELECT COUNT(*) FROM LECTORES WHERE ID_LECTOR=:id",{"id":int(id_lector)})
            if not cur.fetchone()[0]: return jsonify(error="El lector seleccionado no existe."),400
        campos="NOMBRE_USUARIO=:u,NOMBRE_COMPLETO=:n,CORREO=:c,ROL=:r,ACTIVO=:a,ID_LECTOR=:l"
        params={"u":usuario,"n":nombre,"c":correo,"r":rol,"a":activo,"l":int(id_lector) if id_lector else None,"id":id_usuario}
        if password:
            campos+=",PASSWORD_HASH=:p"; params["p"]=generate_password_hash(password)
        cur.execute("UPDATE USUARIOS SET "+campos+" WHERE ID_USUARIO=:id",params)
        conn.commit()
        if id_usuario==session.get("id_usuario"):
            session["usuario"]=usuario; session["nombre"]=nombre; session["id_lector"]=int(id_lector) if id_lector else None
        return jsonify(ok=True,mensaje="Usuario actualizado en Oracle.")
    except Exception as e:
        conn.rollback(); app.logger.exception("Error actualizando usuario")
        return jsonify(error="No se pudo actualizar el usuario: "+str(e)),500
    finally:
        if cur: cur.close()
        conn.close()

@app.delete("/api/usuarios/<int:id_usuario>")
@requiere_login
def eliminar_usuario(id_usuario):
    if not _solo_admin(): return jsonify(error="Solo un administrador puede eliminar usuarios."),403
    if id_usuario==session.get("id_usuario"): return jsonify(error="No puedes eliminar tu propia cuenta."),400
    conn=conectar(); cur=None
    if conn is None: return jsonify(error="No se pudo conectar con Oracle."),503
    try:
        cur=conn.cursor(); cur.execute("SELECT ROL,ACTIVO FROM USUARIOS WHERE ID_USUARIO=:id",{"id":id_usuario}); fila=cur.fetchone()
        if not fila: return jsonify(error="Usuario no encontrado."),404
        if str(fila[0]).upper()=="ADMIN" and int(fila[1])==1:
            cur.execute("SELECT COUNT(*) FROM USUARIOS WHERE UPPER(ROL)='ADMIN' AND ACTIVO=1")
            if cur.fetchone()[0]<=1: return jsonify(error="No puedes eliminar al último administrador activo."),400
        cur.execute("DELETE FROM USUARIOS WHERE ID_USUARIO=:id",{"id":id_usuario}); conn.commit()
        return jsonify(ok=True,mensaje="Usuario eliminado de Oracle.")
    except Exception as e:
        conn.rollback(); app.logger.exception("Error eliminando usuario")
        return jsonify(error="No se pudo eliminar el usuario: "+str(e)),500
    finally:
        if cur: cur.close()
        conn.close()


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
