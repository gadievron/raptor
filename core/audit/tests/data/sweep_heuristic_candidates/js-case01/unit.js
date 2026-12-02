function bad6(userinput) {
    const { Pool } = require('pg')
    const pool = new Pool()
    pool
                                   
      .query('SELECT * FROM users WHERE id =' + userinput)
      .then(res => console.log('user:', res.rows[0]))
      .catch(err =>
        setImmediate(() => {
          throw err
        })
      )
}
