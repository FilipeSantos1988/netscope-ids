import json

class Counter: 

    def __init__(self): 
        pass

    def count(self, data, refTable, filename):
        counts = {}
        for ref in refTable: 
            counts[ref] = data.count(ref)
        return counts


    def save(self, counts, filename): 
        with open(filename, "w") as f: 
            json.dump(counts, f, indent=4)

    def count_and_save(self, data, ref_table, filename):
         counts = self.count(data, ref_table, filename) 
         self.save(counts, filename) 
         return counts