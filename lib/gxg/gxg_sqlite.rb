# See: https://github.com/crystal-lang/crystal-sqlite3
# See: http://sequel.jeremyevans.net/documentation.html
# See: https://github.com/jeremyevans/sequel
if defined?(::External::Database::Sqlite)
else
    if  ::RUBY_ENGINE == "jruby"
        require 'java'
        require 'jdbc/sqlite3'
        java_import("org.sqlite.JDBC")
    else
        require "sqlite3"
    end
end