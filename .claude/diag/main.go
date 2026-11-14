// Read-only: report which nodes_v2/inbounds_v2 rows fail the backup export
// validator. Prints ids, names and JSON paths only — never values.
package main

import (
	"database/sql"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"net/url"
	"os"

	contractinbound "github.com/Asutorufa/yuhaiin/pkg/contract/inbound"
	contractnode "github.com/Asutorufa/yuhaiin/pkg/contract/node"
	"github.com/Asutorufa/yuhaiin/pkg/storage/sqlite"
	"github.com/Asutorufa/yuhaiin/pkg/storage/sqlite/configbackup"
)

func main() {
	u := url.URL{Scheme: "file", Path: os.Args[1], RawQuery: "mode=ro"}
	db, err := sql.Open(sqlite.DriverName(), u.String())
	if err != nil {
		panic(err)
	}
	defer db.Close()
	check(db, "nodes_v2", func(s string) (string, bool, error) { return configbackup.Node(s) }, func() any { return &contractnode.Node{} })
	check(db, "inbounds_v2", func(s string) (string, bool, error) { return configbackup.Inbound(s) }, func() any { return &contractinbound.Inbound{} })
}

func check(db *sql.DB, table string, fn func(string) (string, bool, error), target func() any) {
	rows, err := db.Query(`SELECT id, name, data_json FROM ` + table)
	if err != nil {
		fmt.Println(table, "query:", err)
		return
	}
	defer rows.Close()
	total, bad := 0, 0
	for rows.Next() {
		var id, name, data string
		if err := rows.Scan(&id, &name, &data); err != nil {
			panic(err)
		}
		total++
		if _, _, err := fn(data); err == nil {
			continue
		}
		bad++
		red, _, _ := configbackup.Endpoint(data)
		uerr := json.Unmarshal(jsontext.Value(red), target(), json.RejectUnknownMembers(true), json.MatchCaseInsensitiveNames(true))
		detail := ""
		if se, ok := uerr.(*json.SemanticError); ok {
			detail = fmt.Sprintf("path=%s kind=%v goType=%v err=%v", se.JSONPointer, se.JSONKind, se.GoType, se.Err)
		} else if uerr != nil {
			detail = "decode failed (non-semantic)"
		}
		fmt.Printf("[%s] FAIL id=%s name=%q %s\n", table, id, name, detail)
	}
	fmt.Printf("[%s] %d rows, %d failing\n", table, total, bad)
}
