-- Gives the count of the rows that the statement before this one changed, in the same list
-- (STO-3, STO-9). The function changes() does not count the rows of a cascade.
-- Parameters: none.
SELECT changes() AS "rows!: i64"
