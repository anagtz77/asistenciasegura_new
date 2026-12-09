
from flask import Flask, render_template, request, redirect, url_for, session, flash, abort
import mysql.connector
from werkzeug.security import check_password_hash, generate_password_hash
from functools import wraps
from datetime import datetime

app = Flask(__name__)

# ==========================================
# CONFIGURACION
# ==========================================
# Cambia esta clave por una propia y segura
app.secret_key = "CAMBIA_ESTA_CLAVE_POR_UNA_CLAVE_SEGURA"


# ==========================================
# CONEXION A MYSQL (XAMPP)
# ==========================================
def conectar():
    return mysql.connector.connect(
        host="localhost",
        user="root",
        password="",
        database="asistencia_segura",
        port=3306
    )


# ==========================================
# PROTEGER PANTALLAS
# ==========================================
def login_requerido(funcion):
    @wraps(funcion)
    def verificar(*args, **kwargs):
        if "usuario_id" not in session:
            return redirect(url_for("login"))

        return funcion(*args, **kwargs)

    return verificar


# ==========================================
# PERMISOS PARA ADMINISTRAR USUARIOS
# ==========================================
def administracion_requerida(funcion):
    @wraps(funcion)
    @login_requerido
    def verificar(*args, **kwargs):

        roles_autorizados = (
            "Dirección / Subdirección",
            "Control Escolar"
        )

        if session.get("rol") not in roles_autorizados:
            abort(403)

        return funcion(*args, **kwargs)

    return verificar


# ==========================================
# INICIAR SESION
# ==========================================
@app.route("/", methods=["GET", "POST"])
@app.route("/login", methods=["GET", "POST"])
def login():

    if "usuario_id" in session:
        return redirect(url_for("panel_principal"))

    if request.method == "POST":

        correo = request.form.get("correo", "").strip().lower()
        password = request.form.get("password", "")

        conexion = conectar()
        cursor = conexion.cursor(dictionary=True)

        try:
            cursor.execute("""
                SELECT u.id, u.nombre, u.correo,
                       u.password_hash, u.estado,
                       r.nombre AS rol
                FROM usuarios u
                INNER JOIN roles r ON u.rol_id = r.id
                WHERE u.correo = %s
            """, (correo,))

            usuario = cursor.fetchone()

        finally:
            cursor.close()
            conexion.close()

        if (
            usuario
            and usuario["estado"] == "Activo"
            and check_password_hash(
                usuario["password_hash"], password
            )
        ):

            session.clear()
            session["usuario_id"] = usuario["id"]
            session["nombre"] = usuario["nombre"]
            session["rol"] = usuario["rol"]

            return redirect(url_for("usuarios_permisos"))

        flash("Correo o contraseña incorrectos", "error")

    return render_template("login.html")


# ==========================================
# PANEL PRINCIPAL
# ==========================================

@app.route("/panel-principal")
@login_requerido
def panel_principal():

    # DATOS DE EJEMPLO
    # Posteriormente se conectarán con MySQL.

    inscritos = 512
    presentes = 487
    retardos = 18
    faltas = 25

    porcentaje_presentes = round(
        (presentes / inscritos) * 100, 1
    ) if inscritos > 0 else 0

    # ULTIMAS LECTURAS DE EJEMPLO

    lecturas = [
        {
            "hora": "07:16",
            "alumno": "Diego Ramírez Cruz",
            "grupo": "501",
            "carril": "Carril 1",
            "estatus": "Retardo"
        },
        {
            "hora": "07:09",
            "alumno": "Ana Sofía Pérez Gil",
            "grupo": "303",
            "carril": "Carril 2",
            "estatus": "Puntual"
        },
        {
            "hora": "07:08",
            "alumno": "Luis Ángel Torres",
            "grupo": "501",
            "carril": "Carril 1",
            "estatus": "Puntual"
        },
        {
            "hora": "07:05",
            "alumno": "Valeria Núñez Soto",
            "grupo": "105",
            "carril": "Carril 3",
            "estatus": "Puntual"
        }
    ]

    # ESTADO DE LOS CARRILES

    carriles = [
        {
            "nombre": "Carril 1",
            "ubicacion": "Entrada principal",
            "estado": "En línea"
        },
        {
            "nombre": "Carril 2",
            "ubicacion": "Entrada principal",
            "estado": "En línea"
        },
        {
            "nombre": "Carril 3",
            "ubicacion": "Acceso lateral",
            "estado": "Sin conexión"
        }
    ]

    return render_template(
        "dashboard.html",
        nombre=session["nombre"],
        rol=session["rol"],
        fecha=datetime.now().strftime("%d/%m/%Y"),
        inscritos=inscritos,
        presentes=presentes,
        retardos=retardos,
        faltas=faltas,
        porcentaje_presentes=porcentaje_presentes,
        lecturas=lecturas,
        carriles=carriles,
        aviso_carril="El carril 3 no está enviando lecturas desde las 07:02."
    )


# ==========================================
# LISTA DE USUARIOS
# ==========================================
@app.route("/usuarios-permisos/")
@login_requerido
def usuarios_permisos():

    conexion = conectar()
    cursor = conexion.cursor(dictionary=True)

    try:
        cursor.execute("""
            SELECT u.id,
                   u.nombre,
                   u.correo,
                   u.rol_id,
                   r.nombre AS rol,
                   u.estado
            FROM usuarios u
            INNER JOIN roles r ON u.rol_id = r.id
            ORDER BY u.nombre
        """)

        usuarios = cursor.fetchall()

    finally:
        cursor.close()
        conexion.close()

    puede_editar = session.get("rol") in (
        "Dirección / Subdirección",
        "Control Escolar"
    )

    return render_template(
        "usuarios.html",
        usuarios=usuarios,
        nombre=session["nombre"],
        rol=session["rol"],
        puede_editar=puede_editar
    )


# ==========================================
# REGISTRAR NUEVO USUARIO
# ==========================================
@app.route("/usuarios/nuevo", methods=["GET", "POST"])
@administracion_requerida
def nuevo_usuario():

    conexion = conectar()
    cursor = conexion.cursor(dictionary=True)

    try:
        cursor.execute("""
            SELECT id, nombre
            FROM roles
            ORDER BY nombre
        """)

        roles = cursor.fetchall()

        if request.method == "POST":

            nombre = request.form.get("nombre", "").strip()
            correo = request.form.get("correo", "").strip().lower()
            password = request.form.get("password", "")
            rol_id = request.form.get("rol_id", "")
            estado = request.form.get("estado", "Activo")

            if not nombre or not correo or not password or not rol_id:

                flash(
                    "Completa todos los campos obligatorios.",
                    "error"
                )

            elif len(password) < 8:

                flash(
                    "La contraseña debe tener al menos 8 caracteres.",
                    "error"
                )

            elif estado not in ("Activo", "Bloqueado"):

                flash(
                    "Selecciona un estado válido.",
                    "error"
                )

            else:

                cursor.execute("""
                    SELECT id
                    FROM usuarios
                    WHERE correo = %s
                """, (correo,))

                existente = cursor.fetchone()

                if existente:

                    flash(
                        "Ese correo ya está registrado.",
                        "error"
                    )

                else:

                    cursor.execute("""
                        SELECT id
                        FROM roles
                        WHERE id = %s
                    """, (rol_id,))

                    rol_valido = cursor.fetchone()

                    if not rol_valido:

                        flash(
                            "Selecciona un rol válido.",
                            "error"
                        )

                    else:

                        password_hash = generate_password_hash(password)

                        cursor.execute("""
                            INSERT INTO usuarios
                                (nombre, correo, password_hash, rol_id, estado)
                            VALUES (%s, %s, %s, %s, %s)
                        """, (
                            nombre,
                            correo,
                            password_hash,
                            int(rol_id),
                            estado
                        ))

                        conexion.commit()

                        flash(
                            "Usuario registrado correctamente.",
                            "success"
                        )

                        return redirect(url_for("usuarios_permisos"))

    finally:
        cursor.close()
        conexion.close()

    return render_template(
        "usuario_form.html",
        titulo="Nuevo usuario",
        usuario=None,
        roles=roles,
        accion=url_for("nuevo_usuario")
    )


# ==========================================
# EDITAR USUARIO
# ==========================================
@app.route("/usuarios/editar/<int:usuario_id>", methods=["GET", "POST"])
@administracion_requerida
def editar_usuario(usuario_id):

    conexion = conectar()
    cursor = conexion.cursor(dictionary=True)

    try:
        cursor.execute("""
            SELECT id, nombre, correo, rol_id, estado
            FROM usuarios
            WHERE id = %s
        """, (usuario_id,))

        usuario = cursor.fetchone()

        if not usuario:
            abort(404)

        cursor.execute("""
            SELECT id, nombre
            FROM roles
            ORDER BY nombre
        """)

        roles = cursor.fetchall()

        if request.method == "POST":

            nombre = request.form.get("nombre", "").strip()
            correo = request.form.get("correo", "").strip().lower()
            password = request.form.get("password", "")
            rol_id = request.form.get("rol_id", "")
            estado = request.form.get("estado", "")

            if not nombre or not correo or not rol_id:

                flash(
                    "Nombre, correo y rol son obligatorios.",
                    "error"
                )

            elif password and len(password) < 8:

                flash(
                    "La contraseña debe tener al menos 8 caracteres.",
                    "error"
                )

            elif estado not in ("Activo", "Bloqueado"):

                flash(
                    "Selecciona un estado válido.",
                    "error"
                )

            else:

                cursor.execute("""
                    SELECT id
                    FROM usuarios
                    WHERE correo = %s AND id <> %s
                """, (correo, usuario_id))

                correo_existente = cursor.fetchone()

                if correo_existente:

                    flash(
                        "Ese correo ya pertenece a otro usuario.",
                        "error"
                    )

                else:

                    cursor.execute("""
                        SELECT id
                        FROM roles
                        WHERE id = %s
                    """, (rol_id,))

                    rol_valido = cursor.fetchone()

                    if not rol_valido:

                        flash(
                            "Selecciona un rol válido.",
                            "error"
                        )

                    else:

                        if password:

                            password_hash = generate_password_hash(password)

                            cursor.execute("""
                                UPDATE usuarios
                                SET nombre = %s,
                                    correo = %s,
                                    password_hash = %s,
                                    rol_id = %s,
                                    estado = %s
                                WHERE id = %s
                            """, (
                                nombre,
                                correo,
                                password_hash,
                                int(rol_id),
                                estado,
                                usuario_id
                            ))

                        else:

                            cursor.execute("""
                                UPDATE usuarios
                                SET nombre = %s,
                                    correo = %s,
                                    rol_id = %s,
                                    estado = %s
                                WHERE id = %s
                            """, (
                                nombre,
                                correo,
                                int(rol_id),
                                estado,
                                usuario_id
                            ))

                        conexion.commit()

                        flash(
                            "Usuario actualizado correctamente.",
                            "success"
                        )

                        return redirect(url_for("usuarios_permisos"))

    finally:
        cursor.close()
        conexion.close()

    return render_template(
        "usuario_form.html",
        titulo="Editar usuario",
        usuario=usuario,
        roles=roles,
        accion=url_for(
            "editar_usuario",
            usuario_id=usuario_id
        )
    )


# ==========================================
# ELIMINAR USUARIO
# ==========================================
@app.route("/eliminar_usuario/<int:usuario_id>", methods=["POST"])
@administracion_requerida
def eliminar_usuario(usuario_id):

    conexion = conectar()
    cursor = conexion.cursor()

    try:
        cursor.execute("""
            DELETE FROM usuarios
            WHERE id = %s
        """, (usuario_id,))

        if cursor.rowcount == 0:

            flash(
                "El usuario no existe.",
                "error"
            )

        else:

            conexion.commit()

            flash(
                "Usuario eliminado correctamente.",
                "success"
            )

    except mysql.connector.Error:

        conexion.rollback()

        flash(
            "No se pudo eliminar el usuario. Puede tener registros relacionados.",
            "error"
        )

    finally:
        cursor.close()
        conexion.close()

    return redirect(url_for("usuarios_permisos"))


# ==========================================
# CERRAR SESION
# ==========================================
@app.route("/logout")
def logout():

    session.clear()

    return redirect(url_for("login"))


# ==========================================
# INICIAR SERVIDOR
# DEBE IR AL FINAL DEL ARCHIVO
# ==========================================
if __name__ == "__main__":
    app.run(debug=True)

