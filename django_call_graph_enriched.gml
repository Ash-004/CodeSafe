graph [
  directed 1
  node [
    id 0
    label "C:\CodeSafe\temp_django_project\manage.py::<module>"
    file "C:\CodeSafe\temp_django_project\manage.py"
    type "file"
    scope "project"
    ast_node_type "module"
    code_range "1:22"
  ]
  node [
    id 1
    label "C:\CodeSafe\temp_django_project\panorbit\settings.py::<module>"
    file "C:\CodeSafe\temp_django_project\panorbit\settings.py"
    type "file"
    scope "project"
    ast_node_type "module"
    code_range "1:150"
  ]
  node [
    id 2
    label "C:\CodeSafe\temp_django_project\panorbit\urls.py::<module>"
    file "C:\CodeSafe\temp_django_project\panorbit\urls.py"
    type "file"
    scope "project"
    ast_node_type "module"
    code_range "1:22"
  ]
  node [
    id 3
    label "C:\CodeSafe\temp_django_project\panorbit\wsgi.py::<module>"
    file "C:\CodeSafe\temp_django_project\panorbit\wsgi.py"
    type "file"
    scope "project"
    ast_node_type "module"
    code_range "1:16"
  ]
  node [
    id 4
    label "C:\CodeSafe\temp_django_project\panorbit\__init__.py::<module>"
    file "C:\CodeSafe\temp_django_project\panorbit\__init__.py"
    type "file"
    scope "project"
    ast_node_type "module"
    code_range "1:3"
  ]
  node [
    id 5
    label "C:\CodeSafe\temp_django_project\world\admin.py::<module>"
    file "C:\CodeSafe\temp_django_project\world\admin.py"
    type "file"
    scope "project"
    ast_node_type "module"
    code_range "1:8"
  ]
  node [
    id 6
    label "C:\CodeSafe\temp_django_project\world\apps.py::<module>"
    file "C:\CodeSafe\temp_django_project\world\apps.py"
    type "file"
    scope "project"
    ast_node_type "module"
    code_range "1:5"
  ]
  node [
    id 7
    label "C:\CodeSafe\temp_django_project\world\apps.py::WorldConfig"
    file "C:\CodeSafe\temp_django_project\world\apps.py"
    type "class_definition"
    scope "project"
    ast_node_type "class_definition"
    ast_node_text "class WorldConfig(AppConfig):&#13;&#10;    name = 'world'"
    code_range "3:4"
  ]
  node [
    id 8
    label "C:\CodeSafe\temp_django_project\world\apps.py::WorldConfig.name"
    file "C:\CodeSafe\temp_django_project\world\apps.py"
    type "attribute"
    scope "project"
    ast_node_type "identifier"
    ast_node_text "name"
    code_range "4:4"
    inferred_type "str"
  ]
  node [
    id 9
    label "C:\CodeSafe\temp_django_project\world\models.py::<module>"
    file "C:\CodeSafe\temp_django_project\world\models.py"
    type "file"
    scope "project"
    ast_node_type "module"
    code_range "1:112"
  ]
  node [
    id 10
    label "C:\CodeSafe\temp_django_project\world\models.py::City"
    file "C:\CodeSafe\temp_django_project\world\models.py"
    type "class_definition"
    scope "project"
    ast_node_type "class_definition"
    ast_node_text "class City(models.Model):&#13;&#10;    id = models.AutoField(db_column='ID', primary_key=True)  # Field name made lowercase.&#13;&#10;    name = models.CharField(db_column='Name', max_length=35)  # Field name made lowercase.&#13;&#10;    countrycode = models.ForeignKey('Country', models.DO_NOTHING, db_column='CountryCode')  # Field name made lowercase.&#13;&#10;    district = models.CharField(db_column='District', max_length=20)  # Field name made lowercase.&#13;&#10;    population = models.IntegerField(db_column='Population')  # Field name made lowercase.&#13;&#10;&#13;&#10;    class Meta:&#13;&#10;        managed = False&#13;&#10;        db_table = 'city'"
    code_range "16:25"
  ]
  node [
    id 11
    label "C:\CodeSafe\temp_django_project\world\models.py::City.id"
    file "C:\CodeSafe\temp_django_project\world\models.py"
    type "attribute"
    scope "project"
    ast_node_type "identifier"
    ast_node_text "id"
    code_range "17:17"
  ]
  node [
    id 12
    label "C:\CodeSafe\temp_django_project\world\models.py::City.name"
    file "C:\CodeSafe\temp_django_project\world\models.py"
    type "attribute"
    scope "project"
    ast_node_type "identifier"
    ast_node_text "name"
    code_range "18:18"
  ]
  node [
    id 13
    label "C:\CodeSafe\temp_django_project\world\models.py::City.countrycode"
    file "C:\CodeSafe\temp_django_project\world\models.py"
    type "attribute"
    scope "project"
    ast_node_type "identifier"
    ast_node_text "countrycode"
    code_range "19:19"
  ]
  node [
    id 14
    label "C:\CodeSafe\temp_django_project\world\models.py::City.district"
    file "C:\CodeSafe\temp_django_project\world\models.py"
    type "attribute"
    scope "project"
    ast_node_type "identifier"
    ast_node_text "district"
    code_range "20:20"
  ]
  node [
    id 15
    label "C:\CodeSafe\temp_django_project\world\models.py::City.population"
    file "C:\CodeSafe\temp_django_project\world\models.py"
    type "attribute"
    scope "project"
    ast_node_type "identifier"
    ast_node_text "population"
    code_range "21:21"
  ]
  node [
    id 16
    label "C:\CodeSafe\temp_django_project\world\models.py::Meta"
    file "C:\CodeSafe\temp_django_project\world\models.py"
    type "class_definition"
    scope "project"
    ast_node_type "class_definition"
    ast_node_text "class Meta:&#13;&#10;        managed = False&#13;&#10;        db_table = 'city'"
    code_range "23:25"
  ]
  node [
    id 17
    label "C:\CodeSafe\temp_django_project\world\models.py::City.Meta.managed"
    file "C:\CodeSafe\temp_django_project\world\models.py"
    type "attribute"
    scope "project"
    ast_node_type "identifier"
    ast_node_text "managed"
    code_range "24:24"
    inferred_type "bool"
  ]
  node [
    id 18
    label "C:\CodeSafe\temp_django_project\world\models.py::City.Meta.db_table"
    file "C:\CodeSafe\temp_django_project\world\models.py"
    type "attribute"
    scope "project"
    ast_node_type "identifier"
    ast_node_text "db_table"
    code_range "25:25"
    inferred_type "str"
  ]
  node [
    id 19
    label "C:\CodeSafe\temp_django_project\world\models.py::Country"
    file "C:\CodeSafe\temp_django_project\world\models.py"
    type "class_definition"
    scope "project"
    ast_node_type "class_definition"
    ast_node_text "class Country(models.Model):&#13;&#10;    code = models.CharField(db_column='Code', primary_key=True, max_length=3)  # Field name made lowercase.&#13;&#10;    name = models.CharField(db_column='Name', max_length=52)  # Field name made lowercase.&#13;&#10;    continent = models.CharField(db_column='Continent', max_length=13)  # Field name made lowercase.&#13;&#10;    region = models.CharField(db_column='Region', max_length=26)  # Field name made lowercase.&#13;&#10;    surfacearea = models.FloatField(db_column='SurfaceArea')  # Field name made lowercase.&#13;&#10;    indepyear = models.SmallIntegerField(db_column='IndepYear', blank=True, null=True)  # Field name made lowercase.&#13;&#10;    population = models.IntegerField(db_column='Population')  # Field name made lowercase.&#13;&#10;    lifeexpectancy = models.FloatField(db_column='LifeExpectancy', blank=True, null=True)  # Field name made lowercase.&#13;&#10;    gnp = models.FloatField(db_column='GNP', blank=True, null=True)  # Field name made lowercase.&#13;&#10;    gnpold = models.FloatField(db_column='GNPOld', blank=True, null=True)  # Field name made lowercase.&#13;&#10;    localname = models.CharField(db_column='LocalName', max_length=45)  # Field name made lowercase.&#13;&#10;    governmentform = models.CharField(db_column='GovernmentForm', max_length=45)  # Field name made lowercase.&#13;&#10;    headofstate = models.CharField(db_column='HeadOfState', max_length=60, blank=True, null=True)  # Field name made lowercase.&#13;&#10;    capital = models.IntegerField(db_column='Capital', blank=True, null=True)  # Field name made lowercase.&#13;&#10;    code2 = models.CharField(db_column='Code2', max_length=2)  # Field name made lowercase.&#13;&#10;&#13;&#10;    class Meta:&#13;&#10;        managed = False&#13;&#10;        db_table = 'country'"
    code_range "28:47"
  ]
  node [
    id 20
    label "C:\CodeSafe\temp_django_project\world\models.py::Country.code"
    file "C:\CodeSafe\temp_django_project\world\models.py"
    type "attribute"
    scope "project"
    ast_node_type "identifier"
    ast_node_text "code"
    code_range "29:29"
  ]
  node [
    id 21
    label "C:\CodeSafe\temp_django_project\world\models.py::Country.name"
    file "C:\CodeSafe\temp_django_project\world\models.py"
    type "attribute"
    scope "project"
    ast_node_type "identifier"
    ast_node_text "name"
    code_range "30:30"
  ]
  node [
    id 22
    label "C:\CodeSafe\temp_django_project\world\models.py::Country.continent"
    file "C:\CodeSafe\temp_django_project\world\models.py"
    type "attribute"
    scope "project"
    ast_node_type "identifier"
    ast_node_text "continent"
    code_range "31:31"
  ]
  node [
    id 23
    label "C:\CodeSafe\temp_django_project\world\models.py::Country.region"
    file "C:\CodeSafe\temp_django_project\world\models.py"
    type "attribute"
    scope "project"
    ast_node_type "identifier"
    ast_node_text "region"
    code_range "32:32"
  ]
  node [
    id 24
    label "C:\CodeSafe\temp_django_project\world\models.py::Country.surfacearea"
    file "C:\CodeSafe\temp_django_project\world\models.py"
    type "attribute"
    scope "project"
    ast_node_type "identifier"
    ast_node_text "surfacearea"
    code_range "33:33"
  ]
  node [
    id 25
    label "C:\CodeSafe\temp_django_project\world\models.py::Country.indepyear"
    file "C:\CodeSafe\temp_django_project\world\models.py"
    type "attribute"
    scope "project"
    ast_node_type "identifier"
    ast_node_text "indepyear"
    code_range "34:34"
  ]
  node [
    id 26
    label "C:\CodeSafe\temp_django_project\world\models.py::Country.population"
    file "C:\CodeSafe\temp_django_project\world\models.py"
    type "attribute"
    scope "project"
    ast_node_type "identifier"
    ast_node_text "population"
    code_range "35:35"
  ]
  node [
    id 27
    label "C:\CodeSafe\temp_django_project\world\models.py::Country.lifeexpectancy"
    file "C:\CodeSafe\temp_django_project\world\models.py"
    type "attribute"
    scope "project"
    ast_node_type "identifier"
    ast_node_text "lifeexpectancy"
    code_range "36:36"
  ]
  node [
    id 28
    label "C:\CodeSafe\temp_django_project\world\models.py::Country.gnp"
    file "C:\CodeSafe\temp_django_project\world\models.py"
    type "attribute"
    scope "project"
    ast_node_type "identifier"
    ast_node_text "gnp"
    code_range "37:37"
  ]
  node [
    id 29
    label "C:\CodeSafe\temp_django_project\world\models.py::Country.gnpold"
    file "C:\CodeSafe\temp_django_project\world\models.py"
    type "attribute"
    scope "project"
    ast_node_type "identifier"
    ast_node_text "gnpold"
    code_range "38:38"
  ]
  node [
    id 30
    label "C:\CodeSafe\temp_django_project\world\models.py::Country.localname"
    file "C:\CodeSafe\temp_django_project\world\models.py"
    type "attribute"
    scope "project"
    ast_node_type "identifier"
    ast_node_text "localname"
    code_range "39:39"
  ]
  node [
    id 31
    label "C:\CodeSafe\temp_django_project\world\models.py::Country.governmentform"
    file "C:\CodeSafe\temp_django_project\world\models.py"
    type "attribute"
    scope "project"
    ast_node_type "identifier"
    ast_node_text "governmentform"
    code_range "40:40"
  ]
  node [
    id 32
    label "C:\CodeSafe\temp_django_project\world\models.py::Country.headofstate"
    file "C:\CodeSafe\temp_django_project\world\models.py"
    type "attribute"
    scope "project"
    ast_node_type "identifier"
    ast_node_text "headofstate"
    code_range "41:41"
  ]
  node [
    id 33
    label "C:\CodeSafe\temp_django_project\world\models.py::Country.capital"
    file "C:\CodeSafe\temp_django_project\world\models.py"
    type "attribute"
    scope "project"
    ast_node_type "identifier"
    ast_node_text "capital"
    code_range "42:42"
  ]
  node [
    id 34
    label "C:\CodeSafe\temp_django_project\world\models.py::Country.code2"
    file "C:\CodeSafe\temp_django_project\world\models.py"
    type "attribute"
    scope "project"
    ast_node_type "identifier"
    ast_node_text "code2"
    code_range "43:43"
  ]
  node [
    id 35
    label "C:\CodeSafe\temp_django_project\world\models.py::Country.Meta.managed"
    file "C:\CodeSafe\temp_django_project\world\models.py"
    type "attribute"
    scope "project"
    ast_node_type "identifier"
    ast_node_text "managed"
    code_range "46:46"
    inferred_type "bool"
  ]
  node [
    id 36
    label "C:\CodeSafe\temp_django_project\world\models.py::Country.Meta.db_table"
    file "C:\CodeSafe\temp_django_project\world\models.py"
    type "attribute"
    scope "project"
    ast_node_type "identifier"
    ast_node_text "db_table"
    code_range "47:47"
    inferred_type "str"
  ]
  node [
    id 37
    label "C:\CodeSafe\temp_django_project\world\models.py::Countrylanguage"
    file "C:\CodeSafe\temp_django_project\world\models.py"
    type "class_definition"
    scope "project"
    ast_node_type "class_definition"
    ast_node_text "class Countrylanguage(models.Model):&#13;&#10;    countrycode = models.ForeignKey(Country, models.DO_NOTHING, db_column='CountryCode', primary_key=True)  # Field name made lowercase.&#13;&#10;    language = models.CharField(db_column='Language', max_length=30)  # Field name made lowercase.&#13;&#10;    isofficial = models.CharField(db_column='IsOfficial', max_length=1)  # Field name made lowercase.&#13;&#10;    percentage = models.FloatField(db_column='Percentage')  # Field name made lowercase.&#13;&#10;&#13;&#10;    class Meta:&#13;&#10;        managed = False&#13;&#10;        db_table = 'countrylanguage'&#13;&#10;        unique_together = (('countrycode', 'language'),)&#13;&#10;&#13;&#10;    def __unicode__(self):&#13;&#10;&#9;return (&#34;country-code: %s language: %s&#34;) %(self.countrycode.name, self.language)"
    code_range "50:62"
  ]
  node [
    id 38
    label "C:\CodeSafe\temp_django_project\world\models.py::Countrylanguage.countrycode"
    file "C:\CodeSafe\temp_django_project\world\models.py"
    type "attribute"
    scope "project"
    ast_node_type "identifier"
    ast_node_text "countrycode"
    code_range "51:51"
  ]
  node [
    id 39
    label "C:\CodeSafe\temp_django_project\world\models.py::Countrylanguage.language"
    file "C:\CodeSafe\temp_django_project\world\models.py"
    type "attribute"
    scope "project"
    ast_node_type "identifier"
    ast_node_text "language"
    code_range "52:52"
  ]
  node [
    id 40
    label "C:\CodeSafe\temp_django_project\world\models.py::Countrylanguage.isofficial"
    file "C:\CodeSafe\temp_django_project\world\models.py"
    type "attribute"
    scope "project"
    ast_node_type "identifier"
    ast_node_text "isofficial"
    code_range "53:53"
  ]
  node [
    id 41
    label "C:\CodeSafe\temp_django_project\world\models.py::Countrylanguage.percentage"
    file "C:\CodeSafe\temp_django_project\world\models.py"
    type "attribute"
    scope "project"
    ast_node_type "identifier"
    ast_node_text "percentage"
    code_range "54:54"
  ]
  node [
    id 42
    label "C:\CodeSafe\temp_django_project\world\models.py::Countrylanguage.Meta.managed"
    file "C:\CodeSafe\temp_django_project\world\models.py"
    type "attribute"
    scope "project"
    ast_node_type "identifier"
    ast_node_text "managed"
    code_range "57:57"
    inferred_type "bool"
  ]
  node [
    id 43
    label "C:\CodeSafe\temp_django_project\world\models.py::Countrylanguage.Meta.db_table"
    file "C:\CodeSafe\temp_django_project\world\models.py"
    type "attribute"
    scope "project"
    ast_node_type "identifier"
    ast_node_text "db_table"
    code_range "58:58"
    inferred_type "str"
  ]
  node [
    id 44
    label "C:\CodeSafe\temp_django_project\world\models.py::Countrylanguage.Meta.unique_together"
    file "C:\CodeSafe\temp_django_project\world\models.py"
    type "attribute"
    scope "project"
    ast_node_type "identifier"
    ast_node_text "unique_together"
    code_range "59:59"
    inferred_type "tuple"
  ]
  node [
    id 45
    label "C:\CodeSafe\temp_django_project\world\models.py::DjangoMigrations"
    file "C:\CodeSafe\temp_django_project\world\models.py"
    type "class_definition"
    scope "project"
    ast_node_type "class_definition"
    ast_node_text "class DjangoMigrations(models.Model):&#13;&#10;    app = models.CharField(max_length=255)&#13;&#10;    name = models.CharField(max_length=255)&#13;&#10;    applied = models.DateTimeField()&#13;&#10;&#13;&#10;    class Meta:&#13;&#10;        managed = False&#13;&#10;        db_table = 'django_migrations'"
    code_range "64:71"
  ]
  node [
    id 46
    label "C:\CodeSafe\temp_django_project\world\models.py::DjangoMigrations.app"
    file "C:\CodeSafe\temp_django_project\world\models.py"
    type "attribute"
    scope "project"
    ast_node_type "identifier"
    ast_node_text "app"
    code_range "65:65"
  ]
  node [
    id 47
    label "C:\CodeSafe\temp_django_project\world\models.py::DjangoMigrations.name"
    file "C:\CodeSafe\temp_django_project\world\models.py"
    type "attribute"
    scope "project"
    ast_node_type "identifier"
    ast_node_text "name"
    code_range "66:66"
  ]
  node [
    id 48
    label "C:\CodeSafe\temp_django_project\world\models.py::DjangoMigrations.applied"
    file "C:\CodeSafe\temp_django_project\world\models.py"
    type "attribute"
    scope "project"
    ast_node_type "identifier"
    ast_node_text "applied"
    code_range "67:67"
  ]
  node [
    id 49
    label "C:\CodeSafe\temp_django_project\world\models.py::DjangoMigrations.Meta.managed"
    file "C:\CodeSafe\temp_django_project\world\models.py"
    type "attribute"
    scope "project"
    ast_node_type "identifier"
    ast_node_text "managed"
    code_range "70:70"
    inferred_type "bool"
  ]
  node [
    id 50
    label "C:\CodeSafe\temp_django_project\world\models.py::DjangoMigrations.Meta.db_table"
    file "C:\CodeSafe\temp_django_project\world\models.py"
    type "attribute"
    scope "project"
    ast_node_type "identifier"
    ast_node_text "db_table"
    code_range "71:71"
    inferred_type "str"
  ]
  node [
    id 51
    label "C:\CodeSafe\temp_django_project\world\models.py::MyCustomUserManager"
    file "C:\CodeSafe\temp_django_project\world\models.py"
    type "class_definition"
    scope "project"
    ast_node_type "class_definition"
    ast_node_text "class MyCustomUserManager(BaseUserManager):&#13;&#10;    def create_user(self, email_id, first_name, last_name, password=None):&#13;&#10;        &#34;&#34;&#34;&#13;&#10;        Creates and saves a User with the given email and password.&#13;&#10;        &#34;&#34;&#34;&#13;&#10;        if not email_id:&#13;&#10;            raise ValueError('Users must have an email address')&#13;&#10;&#13;&#10;        user = self.model(&#13;&#10;            email=MyCustomUserManager.normalize_email(email_id),&#13;&#10;            first_name=first_name,&#13;&#10;            last_name=last_name,&#13;&#10;        )&#13;&#10;&#13;&#10;        user.set_password(password)&#13;&#10;        user.save(using=self._db)&#13;&#10;        return user&#13;&#10;&#13;&#10;    def create_superuser(self, email, password, first_name, last_name=None):&#13;&#10;        u = self.create_user(email_id=email, password=password, first_name=first_name, last_name=last_name)&#13;&#10;        u.is_superuser = True&#13;&#10;        u.is_staff = True&#13;&#10;        u.save(using=self._db)&#13;&#10;        return u"
    code_range "73:96"
  ]
  node [
    id 52
    label "C:\CodeSafe\temp_django_project\world\models.py::MyCustomUserManager.user"
    file "C:\CodeSafe\temp_django_project\world\models.py"
    type "attribute"
    scope "project"
    ast_node_type "identifier"
    ast_node_text "user"
    code_range "81:81"
  ]
  node [
    id 53
    label "C:\CodeSafe\temp_django_project\world\models.py::MyCustomUserManager.u"
    file "C:\CodeSafe\temp_django_project\world\models.py"
    type "attribute"
    scope "project"
    ast_node_type "identifier"
    ast_node_text "u"
    code_range "92:92"
  ]
  node [
    id 54
    label "C:\CodeSafe\temp_django_project\world\models.py::User"
    file "C:\CodeSafe\temp_django_project\world\models.py"
    type "class_definition"
    scope "project"
    ast_node_type "class_definition"
    ast_node_text "class User(AbstractUser):&#13;&#10;    first_name = models.CharField(max_length=100)&#13;&#10;    last_name = models.CharField(max_length=100, blank=True, null=True)&#13;&#10;    username = models.CharField(max_length=100, blank=True, null=True)&#13;&#10;    gender = models.CharField(max_length=100, default=&#34;female&#34;)&#13;&#10;    email = models.CharField(max_length=100, primary_key=True)&#13;&#10;    phone_number = PhoneNumberField(blank=True)&#13;&#10;&#13;&#10;    objects = MyCustomUserManager()&#13;&#10;&#13;&#10;&#13;&#10;    USERNAME_FIELD = &#34;email&#34;&#13;&#10;    REQUIRED_FIELDS = [&#34;first_name&#34;]"
    code_range "98:110"
  ]
  node [
    id 55
    label "C:\CodeSafe\temp_django_project\world\models.py::User.first_name"
    file "C:\CodeSafe\temp_django_project\world\models.py"
    type "attribute"
    scope "project"
    ast_node_type "identifier"
    ast_node_text "first_name"
    code_range "99:99"
  ]
  node [
    id 56
    label "C:\CodeSafe\temp_django_project\world\models.py::User.last_name"
    file "C:\CodeSafe\temp_django_project\world\models.py"
    type "attribute"
    scope "project"
    ast_node_type "identifier"
    ast_node_text "last_name"
    code_range "100:100"
  ]
  node [
    id 57
    label "C:\CodeSafe\temp_django_project\world\models.py::User.username"
    file "C:\CodeSafe\temp_django_project\world\models.py"
    type "attribute"
    scope "project"
    ast_node_type "identifier"
    ast_node_text "username"
    code_range "101:101"
  ]
  node [
    id 58
    label "C:\CodeSafe\temp_django_project\world\models.py::User.gender"
    file "C:\CodeSafe\temp_django_project\world\models.py"
    type "attribute"
    scope "project"
    ast_node_type "identifier"
    ast_node_text "gender"
    code_range "102:102"
  ]
  node [
    id 59
    label "C:\CodeSafe\temp_django_project\world\models.py::User.email"
    file "C:\CodeSafe\temp_django_project\world\models.py"
    type "attribute"
    scope "project"
    ast_node_type "identifier"
    ast_node_text "email"
    code_range "103:103"
  ]
  node [
    id 60
    label "C:\CodeSafe\temp_django_project\world\models.py::User.phone_number"
    file "C:\CodeSafe\temp_django_project\world\models.py"
    type "attribute"
    scope "project"
    ast_node_type "identifier"
    ast_node_text "phone_number"
    code_range "104:104"
  ]
  node [
    id 61
    label "C:\CodeSafe\temp_django_project\world\models.py::User.objects"
    file "C:\CodeSafe\temp_django_project\world\models.py"
    type "attribute"
    scope "project"
    ast_node_type "identifier"
    ast_node_text "objects"
    code_range "106:106"
  ]
  node [
    id 62
    label "C:\CodeSafe\temp_django_project\world\models.py::User.USERNAME_FIELD"
    file "C:\CodeSafe\temp_django_project\world\models.py"
    type "attribute"
    scope "project"
    ast_node_type "identifier"
    ast_node_text "USERNAME_FIELD"
    code_range "109:109"
    inferred_type "str"
  ]
  node [
    id 63
    label "C:\CodeSafe\temp_django_project\world\models.py::User.REQUIRED_FIELDS"
    file "C:\CodeSafe\temp_django_project\world\models.py"
    type "attribute"
    scope "project"
    ast_node_type "identifier"
    ast_node_text "REQUIRED_FIELDS"
    code_range "110:110"
    inferred_type "list"
  ]
  node [
    id 64
    label "C:\CodeSafe\temp_django_project\world\search_indexes.py::<module>"
    file "C:\CodeSafe\temp_django_project\world\search_indexes.py"
    type "file"
    scope "project"
    ast_node_type "module"
    code_range "1:43"
  ]
  node [
    id 65
    label "C:\CodeSafe\temp_django_project\world\search_indexes.py::CityIndex"
    file "C:\CodeSafe\temp_django_project\world\search_indexes.py"
    type "class_definition"
    scope "project"
    ast_node_type "class_definition"
    ast_node_text "class CityIndex(indexes.SearchIndex, indexes.Indexable):&#13;&#10;    text = indexes.CharField(document=True, use_template=True, template_name=&#34;search/city.txt&#34;)&#13;&#10;&#13;&#10;    city_name = indexes.CharField(model_attr=&#34;name&#34;)&#13;&#10;&#13;&#10;    i_city_name = indexes.NgramField(model_attr=&#34;name&#34;)&#13;&#10; &#13;&#10;    def get_model(self):&#13;&#10;        return City&#13;&#10;&#13;&#10;    def index_queryset(self, using=None):&#13;&#10;        return self.get_model().objects.all()"
    code_range "4:15"
  ]
  node [
    id 66
    label "C:\CodeSafe\temp_django_project\world\search_indexes.py::CityIndex.text"
    file "C:\CodeSafe\temp_django_project\world\search_indexes.py"
    type "attribute"
    scope "project"
    ast_node_type "identifier"
    ast_node_text "text"
    code_range "5:5"
  ]
  node [
    id 67
    label "C:\CodeSafe\temp_django_project\world\search_indexes.py::CityIndex.city_name"
    file "C:\CodeSafe\temp_django_project\world\search_indexes.py"
    type "attribute"
    scope "project"
    ast_node_type "identifier"
    ast_node_text "city_name"
    code_range "7:7"
  ]
  node [
    id 68
    label "C:\CodeSafe\temp_django_project\world\search_indexes.py::CityIndex.i_city_name"
    file "C:\CodeSafe\temp_django_project\world\search_indexes.py"
    type "attribute"
    scope "project"
    ast_node_type "identifier"
    ast_node_text "i_city_name"
    code_range "9:9"
  ]
  node [
    id 69
    label "C:\CodeSafe\temp_django_project\world\search_indexes.py::CountryIndex"
    file "C:\CodeSafe\temp_django_project\world\search_indexes.py"
    type "class_definition"
    scope "project"
    ast_node_type "class_definition"
    ast_node_text "class CountryIndex(indexes.SearchIndex, indexes.Indexable):&#13;&#10;    text = indexes.CharField(document=True, use_template=True, template_name=&#34;search/country.txt&#34;)&#13;&#10;&#13;&#10;    country_name = indexes.CharField(model_attr=&#34;name&#34;)&#13;&#10;&#13;&#10;    i_country_name = indexes.NgramField(model_attr=&#34;name&#34;)&#13;&#10; &#13;&#10;    def get_model(self):&#13;&#10;        return Country&#13;&#10;&#13;&#10;    def index_queryset(self, using=None):&#13;&#10;        return self.get_model().objects.all()"
    code_range "17:28"
  ]
  node [
    id 70
    label "C:\CodeSafe\temp_django_project\world\search_indexes.py::CountryIndex.text"
    file "C:\CodeSafe\temp_django_project\world\search_indexes.py"
    type "attribute"
    scope "project"
    ast_node_type "identifier"
    ast_node_text "text"
    code_range "18:18"
  ]
  node [
    id 71
    label "C:\CodeSafe\temp_django_project\world\search_indexes.py::CountryIndex.country_name"
    file "C:\CodeSafe\temp_django_project\world\search_indexes.py"
    type "attribute"
    scope "project"
    ast_node_type "identifier"
    ast_node_text "country_name"
    code_range "20:20"
  ]
  node [
    id 72
    label "C:\CodeSafe\temp_django_project\world\search_indexes.py::CountryIndex.i_country_name"
    file "C:\CodeSafe\temp_django_project\world\search_indexes.py"
    type "attribute"
    scope "project"
    ast_node_type "identifier"
    ast_node_text "i_country_name"
    code_range "22:22"
  ]
  node [
    id 73
    label "C:\CodeSafe\temp_django_project\world\search_indexes.py::CountrylanguageIndex"
    file "C:\CodeSafe\temp_django_project\world\search_indexes.py"
    type "class_definition"
    scope "project"
    ast_node_type "class_definition"
    ast_node_text "class CountrylanguageIndex(indexes.SearchIndex, indexes.Indexable):&#13;&#10;    text = indexes.CharField(document=True, use_template=True, template_name=&#34;search/country_language.txt&#34;)&#13;&#10;&#13;&#10;    language_name = indexes.CharField(model_attr=&#34;language&#34;)&#13;&#10;&#13;&#10;    i_language_name = indexes.NgramField(model_attr=&#34;language&#34;)&#13;&#10; &#13;&#10;    def get_model(self):&#13;&#10;        return Countrylanguage&#13;&#10;&#13;&#10;    def index_queryset(self, using=None):&#13;&#10;        return self.get_model().objects.all()"
    code_range "30:41"
  ]
  node [
    id 74
    label "C:\CodeSafe\temp_django_project\world\search_indexes.py::CountrylanguageIndex.text"
    file "C:\CodeSafe\temp_django_project\world\search_indexes.py"
    type "attribute"
    scope "project"
    ast_node_type "identifier"
    ast_node_text "text"
    code_range "31:31"
  ]
  node [
    id 75
    label "C:\CodeSafe\temp_django_project\world\search_indexes.py::CountrylanguageIndex.language_name"
    file "C:\CodeSafe\temp_django_project\world\search_indexes.py"
    type "attribute"
    scope "project"
    ast_node_type "identifier"
    ast_node_text "language_name"
    code_range "33:33"
  ]
  node [
    id 76
    label "C:\CodeSafe\temp_django_project\world\search_indexes.py::CountrylanguageIndex.i_language_name"
    file "C:\CodeSafe\temp_django_project\world\search_indexes.py"
    type "attribute"
    scope "project"
    ast_node_type "identifier"
    ast_node_text "i_language_name"
    code_range "35:35"
  ]
  node [
    id 77
    label "C:\CodeSafe\temp_django_project\world\tests.py::<module>"
    file "C:\CodeSafe\temp_django_project\world\tests.py"
    type "file"
    scope "project"
    ast_node_type "module"
    code_range "1:3"
  ]
  node [
    id 78
    label "C:\CodeSafe\temp_django_project\world\urls.py::<module>"
    file "C:\CodeSafe\temp_django_project\world\urls.py"
    type "file"
    scope "project"
    ast_node_type "module"
    code_range "1:15"
  ]
  node [
    id 79
    label "C:\CodeSafe\temp_django_project\world\util.py::<module>"
    file "C:\CodeSafe\temp_django_project\world\util.py"
    type "file"
    scope "project"
    ast_node_type "module"
    code_range "1:38"
  ]
  node [
    id 80
    label "C:\CodeSafe\temp_django_project\world\views.py::<module>"
    file "C:\CodeSafe\temp_django_project\world\views.py"
    type "file"
    scope "project"
    ast_node_type "module"
    code_range "1:146"
  ]
  node [
    id 81
    label "EXTERNAL::django.orm.objects.get"
    file "external"
    type "external_orm_method"
    scope "external"
  ]
  node [
    id 82
    label "C:\CodeSafe\temp_django_project\world\__init__.py::<module>"
    file "C:\CodeSafe\temp_django_project\world\__init__.py"
    type "file"
    scope "project"
    ast_node_type "module"
    code_range "1:0"
  ]
  node [
    id 83
    label "C:\CodeSafe\temp_django_project\world\migrations\__init__.py::<module>"
    file "C:\CodeSafe\temp_django_project\world\migrations\__init__.py"
    type "file"
    scope "project"
    ast_node_type "module"
    code_range "1:0"
  ]
  node [
    id 84
    label "C:\CodeSafe\temp_django_project\world\models.py::__unicode__"
    file "C:\CodeSafe\temp_django_project\world\models.py"
    type "function_definition"
    scope "project"
  ]
  node [
    id 85
    label "C:\CodeSafe\temp_django_project\world\models.py::create_user"
    file "C:\CodeSafe\temp_django_project\world\models.py"
    type "function_definition"
    scope "project"
  ]
  node [
    id 86
    label "C:\CodeSafe\temp_django_project\world\models.py::create_superuser"
    file "C:\CodeSafe\temp_django_project\world\models.py"
    type "function_definition"
    scope "project"
  ]
  node [
    id 87
    label "C:\CodeSafe\temp_django_project\world\search_indexes.py::get_model"
    file "C:\CodeSafe\temp_django_project\world\search_indexes.py"
    type "function_definition"
    scope "project"
  ]
  node [
    id 88
    label "C:\CodeSafe\temp_django_project\world\search_indexes.py::index_queryset"
    file "C:\CodeSafe\temp_django_project\world\search_indexes.py"
    type "function_definition"
    scope "project"
  ]
  node [
    id 89
    label "C:\CodeSafe\temp_django_project\world\util.py::otp_generator"
    file "C:\CodeSafe\temp_django_project\world\util.py"
    type "function_definition"
    scope "project"
  ]
  node [
    id 90
    label "C:\CodeSafe\temp_django_project\world\util.py::send_otp_email"
    file "C:\CodeSafe\temp_django_project\world\util.py"
    type "function_definition"
    scope "project"
  ]
  node [
    id 91
    label "C:\CodeSafe\temp_django_project\world\util.py::validate_otp"
    file "C:\CodeSafe\temp_django_project\world\util.py"
    type "function_definition"
    scope "project"
  ]
  node [
    id 92
    label "C:\CodeSafe\temp_django_project\world\views.py::home"
    file "C:\CodeSafe\temp_django_project\world\views.py"
    type "function_definition"
    scope "project"
  ]
  node [
    id 93
    label "C:\CodeSafe\temp_django_project\world\views.py::search"
    file "C:\CodeSafe\temp_django_project\world\views.py"
    type "function_definition"
    scope "project"
  ]
  node [
    id 94
    label "C:\CodeSafe\temp_django_project\world\views.py::signup"
    file "C:\CodeSafe\temp_django_project\world\views.py"
    type "function_definition"
    scope "project"
  ]
  node [
    id 95
    label "C:\CodeSafe\temp_django_project\world\views.py::signup_validate"
    file "C:\CodeSafe\temp_django_project\world\views.py"
    type "function_definition"
    scope "project"
  ]
  node [
    id 96
    label "C:\CodeSafe\temp_django_project\world\views.py::c_login"
    file "C:\CodeSafe\temp_django_project\world\views.py"
    type "function_definition"
    scope "project"
  ]
  node [
    id 97
    label "C:\CodeSafe\temp_django_project\world\views.py::send_otp"
    file "C:\CodeSafe\temp_django_project\world\views.py"
    type "function_definition"
    scope "project"
  ]
  node [
    id 98
    label "C:\CodeSafe\temp_django_project\world\views.py::login_validate"
    file "C:\CodeSafe\temp_django_project\world\views.py"
    type "function_definition"
    scope "project"
  ]
  node [
    id 99
    label "C:\CodeSafe\temp_django_project\world\views.py::c_logout"
    file "C:\CodeSafe\temp_django_project\world\views.py"
    type "function_definition"
    scope "project"
  ]
  node [
    id 100
    label "C:\CodeSafe\temp_django_project\world\views.py::get_country_details"
    file "C:\CodeSafe\temp_django_project\world\views.py"
    type "function_definition"
    scope "project"
  ]
  node [
    id 101
    label "UNRESOLVED_PROJECT::ImportError"
    file "unknown"
    type "unresolved_project"
    scope "unresolved_project"
  ]
  node [
    id 102
    label "UNRESOLVED_PROJECT::url"
    file "unknown"
    type "unresolved_project"
    scope "unresolved_project"
  ]
  node [
    id 103
    label "UNRESOLVED_PROJECT::ValueError"
    file "unknown"
    type "unresolved_project"
    scope "unresolved_project"
  ]
  node [
    id 104
    label "UNRESOLVED_PROJECT::self.model"
    file "unknown"
    type "unresolved_project"
    scope "unresolved_project"
  ]
  node [
    id 105
    label "UNRESOLVED_PROJECT::MyCustomUserManager.normalize_email"
    file "unknown"
    type "unresolved_project"
    scope "unresolved_project"
  ]
  node [
    id 106
    label "UNRESOLVED_PROJECT::user.set_password"
    file "unknown"
    type "unresolved_project"
    scope "unresolved_project"
  ]
  node [
    id 107
    label "UNRESOLVED_PROJECT::user.save"
    file "unknown"
    type "unresolved_project"
    scope "unresolved_project"
  ]
  node [
    id 108
    label "UNRESOLVED_PROJECT::self.create_user"
    file "unknown"
    type "unresolved_project"
    scope "unresolved_project"
  ]
  node [
    id 109
    label "UNRESOLVED_PROJECT::u.save"
    file "unknown"
    type "unresolved_project"
    scope "unresolved_project"
  ]
  node [
    id 110
    label "UNRESOLVED_PROJECT::MyCustomUserManager"
    file "unknown"
    type "unresolved_project"
    scope "unresolved_project"
  ]
  node [
    id 111
    label "UNRESOLVED_PROJECT::self.get_model"
    file "unknown"
    type "unresolved_project"
    scope "unresolved_project"
  ]
  node [
    id 112
    label "UNRESOLVED_PROJECT::email.send"
    file "unknown"
    type "unresolved_project"
    scope "unresolved_project"
  ]
  node [
    id 113
    label "UNRESOLVED_PROJECT::request.get"
    file "unknown"
    type "unresolved_project"
    scope "unresolved_project"
  ]
  node [
    id 114
    label "UNRESOLVED_PROJECT::JsonResponse"
    file "unknown"
    type "unresolved_project"
    scope "unresolved_project"
  ]
  node [
    id 115
    label "EXTERNAL::django.orm.objects.filter"
    file "external"
    type "external_orm_method"
    scope "external"
  ]
  node [
    id 116
    label "UNRESOLVED_PROJECT::body.get"
    file "unknown"
    type "unresolved_project"
    scope "unresolved_project"
  ]
  node [
    id 117
    label "EXTERNAL::django.orm.objects.create"
    file "external"
    type "external_orm_method"
    scope "external"
  ]
  node [
    id 118
    label "UNRESOLVED_PROJECT::otp_generator"
    file "unknown"
    type "unresolved_project"
    scope "unresolved_project"
  ]
  node [
    id 119
    label "UNRESOLVED_PROJECT::send_otp_email"
    file "unknown"
    type "unresolved_project"
    scope "unresolved_project"
  ]
  node [
    id 120
    label "UNRESOLVED_PROJECT::login"
    file "unknown"
    type "unresolved_project"
    scope "unresolved_project"
  ]
  node [
    id 121
    label "UNRESOLVED_PROJECT::HttpResponseRedirect"
    file "unknown"
    type "unresolved_project"
    scope "unresolved_project"
  ]
  edge [
    source 0
    target 101
    type "calls"
    category "function_call"
    label "calls"
    unresolved 1
  ]
  edge [
    source 2
    target 102
    type "calls"
    category "function_call"
    label "calls"
    unresolved 1
  ]
  edge [
    source 9
    target 110
    type "calls"
    category "function_call"
    label "calls"
    unresolved 1
  ]
  edge [
    source 90
    target 112
    type "calls"
    category "function_call"
    label "calls"
    unresolved 1
  ]
  edge [
    source 93
    target 113
    type "calls"
    category "function_call"
    label "calls"
    unresolved 1
  ]
  edge [
    source 93
    target 114
    type "reads"
    category "function_call"
    label "calls"
    unresolved 1
  ]
  edge [
    source 95
    target 114
    type "reads"
    category "function_call"
    label "calls"
    unresolved 1
  ]
  edge [
    source 95
    target 116
    type "calls"
    category "function_call"
    label "calls"
    unresolved 1
  ]
  edge [
    source 95
    target 118
    type "reads"
    category "function_call"
    label "calls"
    unresolved 1
  ]
  edge [
    source 95
    target 119
    type "reads"
    category "function_call"
    label "calls"
    unresolved 1
  ]
  edge [
    source 97
    target 118
    type "reads"
    category "function_call"
    label "calls"
    unresolved 1
  ]
  edge [
    source 97
    target 119
    type "reads"
    category "function_call"
    label "calls"
    unresolved 1
  ]
  edge [
    source 97
    target 114
    type "reads"
    category "function_call"
    label "calls"
    unresolved 1
  ]
  edge [
    source 97
    target 116
    type "calls"
    category "function_call"
    label "calls"
    unresolved 1
  ]
  edge [
    source 98
    target 114
    type "reads"
    category "function_call"
    label "calls"
    unresolved 1
  ]
  edge [
    source 98
    target 113
    type "calls"
    category "function_call"
    label "calls"
    unresolved 1
  ]
  edge [
    source 98
    target 116
    type "calls"
    category "function_call"
    label "calls"
    unresolved 1
  ]
  edge [
    source 98
    target 120
    type "reads"
    category "function_call"
    label "calls"
    unresolved 1
  ]
  edge [
    source 99
    target 121
    type "reads"
    category "function_call"
    label "calls"
    unresolved 1
  ]
]
